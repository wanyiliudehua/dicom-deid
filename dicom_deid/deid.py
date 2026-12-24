"""脱敏主流程"""
from __future__ import annotations
import os
import glob
import re
import json
import hashlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

import pydicom

from .policy import Policy, Profile
from .uid_map import UidMap
from .csa import process_blob

# CSA 私有块标签
CSA_TAGS = [(0x0029, 0x1010), (0x0029, 0x1020)]


@dataclass
class Summary:
    src_files: int = 0
    out_files: int = 0
    tags_cleared: int = 0
    uids_remapped: int = 0
    csa_uids_replaced: int = 0
    renamed_files: int = 0
    uid_map_size: int = 0
    retired_cleared: int = 0          # 曲线/叠加组清除数
    dates_shifted: int = 0            # 日期平移的元素数
    errors: list[tuple[str, str]] = field(default_factory=list)
    # VR=UI 但取值不是合法 UID（如设备序列号被写进 UID 字段）、又无法等长重映射时被置空的字段
    warnings: list[tuple[str, str]] = field(default_factory=list)


def _walk_clear(ds: pydicom.Dataset, clear_kws: set[str], log: list[dict]) -> int:
    """递归清空 PHI，返回清除数"""
    n = 0
    to_clear = []
    seqs = []

    for elem in ds:
        if elem.keyword == "PixelData":
            continue
        if elem.VR == "SQ":
            seqs.append(elem)
            continue
        kw = elem.keyword or ""
        if kw not in clear_kws:
            continue
        try:
            val = str(elem.value)
        except Exception:
            val = ""
        if val:
            to_clear.append(elem)

    for elem in to_clear:
        old = elem.value
        elem.value = ""
        n += 1
        log.append({
            'kw': elem.keyword,
            'tag': str(elem.tag),
            'vr': str(elem.VR),
            'old': str(old)[:80],
            'new': '',
        })

    for seq_elem in seqs:
        if seq_elem.value:
            for item in seq_elem.value:
                n += _walk_clear(item, clear_kws, log)

    return n


_VALID_UID = re.compile(r"^[0-9]+(\.[0-9]+)*$")


def _remap_uids(ds: pydicom.Dataset, uid_kws: set[str], uid_map: UidMap,
                warnings: list[tuple[str, str]] | None = None) -> int:
    """UID 长度保持重映射（含嵌套 Sequence）。

    - 关键字在 uid_kws 中，或 VR=UI 但值不是合法 UID（厂商把序列号等写进 UI 字段）：
      走 UidMap 等长重映射；
    - VR=UI 的非法值若无法等长重映射 → 置空并记录提示，避免原值残留在产物里。
    """
    n = 0
    for elem in ds:
        if elem.VR == "SQ":
            for item in elem.value or []:
                n += _remap_uids(item, uid_kws, uid_map, warnings)
            continue
        kw = elem.keyword or ""
        if elem.VR != "UI":
            if kw in uid_kws:
                old = str(elem.value)
                if old:
                    r = uid_map.get_or_insert(old)
                    if r and len(r[0]) == len(old):
                        elem.value = r[0]
                        n += 1
            continue
        old = str(elem.value)
        if not old:
            continue
        in_kws = kw in uid_kws
        parts: list[str] = []
        changed = False
        for p in old.split("\\"):
            s = p.strip()
            if not s:
                parts.append(s)
                continue
            invalid = not _VALID_UID.match(s)
            if not (in_kws or invalid):
                parts.append(s)
                continue
            r = uid_map.get_or_insert(s)
            if r and len(r[0]) == len(s):
                parts.append(r[0])
                changed = True
                n += 1
            elif invalid:
                # 非法 UID 且无法等长映射 → 置空（不留原始设备/厂商字符串）
                parts.append("")
                changed = True
                n += 1
                if warnings is not None:
                    warnings.append((kw or str(elem.tag), s[:64]))
            else:
                # 合法 UID 但映射不可用（过短）→ 保留
                parts.append(s)
        if changed:
            elem.value = "\\".join(parts)
    return n


def _clear_retired_groups(ds: pydicom.Dataset) -> int:
    """清除退休的曲线/叠加组（5000-50FF / 6000-60FF）——常带烧录文字/标注，递归 SQ。"""
    from .policy import is_retired_overlay_group
    n = 0
    for elem in ds:
        if elem.VR == "SQ":
            for item in elem.value or []:
                n += _clear_retired_groups(item)
            continue
        if not is_retired_overlay_group(elem.tag.group):
            continue
        try:
            v = elem.value
            if v is None or (hasattr(v, "__len__") and len(v) == 0) or str(v).strip() == "":
                continue
        except Exception:
            pass
        elem.value = b"" if elem.VR in ("OB", "OW", "OF", "UN") else ""
        n += 1
    return n


_DATE_HEAD = re.compile(r"^(\d{4})(\d{2})(\d{2})(.*)$", re.S)


def _shift_date_value(s: str, offset: int) -> str | None:
    """DA('YYYYMMDD') / DT('YYYYMMDDHHMMSS...') 前移 offset 天；非法返回 None。"""
    m = _DATE_HEAD.match(s.strip())
    if not m:
        return None
    try:
        from datetime import date, timedelta
        d0 = date(int(m.group(1)), int(m.group(2)), int(m.group(3))) - timedelta(days=offset)
        return d0.strftime("%Y%m%d") + m.group(4)
    except Exception:
        return None


def _date_offset(patient_id: str, max_shift_days: int) -> int:
    """按原始 PatientID 的哈希生成偏移（1..max_shift_days，同患者同偏移）。"""
    import hashlib
    h = hashlib.sha256(f"DEID|date|{patient_id}".encode("utf-8")).hexdigest()
    return 1 + int(h, 16) % max(1, int(max_shift_days))


def _shift_dates(ds: pydicom.Dataset, date_kws: set[str], offset: int) -> int:
    """日期平移（DA/DT，递归 SQ）；时间部分与非法/空值不动。返回修改的元素数。"""
    n = 0
    for elem in ds:
        if elem.VR == "SQ":
            for item in elem.value or []:
                n += _shift_dates(item, date_kws, offset)
            continue
        if (elem.keyword or "") not in date_kws or elem.VR not in ("DA", "DT"):
            continue
        old = "" if elem.value is None else str(elem.value)
        if not old.strip():
            continue
        parts = old.split("\\")
        new_parts = []
        changed = False
        for p in parts:
            ns = _shift_date_value(p, offset)
            if ns is None:
                new_parts.append(p)
            else:
                changed = changed or (ns != p)
                new_parts.append(ns)
        if changed:
            elem.value = "\\".join(new_parts)
            n += 1
    return n


def _apply_overrides(ds: pydicom.Dataset, overrides: dict, warnings: list) -> int:
    """外部 profile 的 remove / replace / hash（递归 SQ）；clear/keep 已并入 clear_keywords。"""
    import hashlib
    n = 0
    for elem in list(ds):
        if elem.VR == "SQ":
            for item in elem.value or []:
                n += _apply_overrides(item, overrides, warnings)
            continue
        kw = elem.keyword or ""
        rule = overrides.get(kw)
        if rule is None:
            continue
        act = getattr(rule, "action", rule)
        try:
            if act == "remove":
                del ds[elem.tag]
                n += 1
            elif act == "replace":
                elem.value = str(getattr(rule, "value", "") or "")
                n += 1
            elif act == "hash":
                length = int(getattr(rule, "length", 0) or 0)
                old = "" if elem.value is None else str(elem.value)
                h = hashlib.sha256(("DEID|" + old).encode("utf-8")).hexdigest()
                elem.value = h[:length] if length > 0 else h
                n += 1
        except Exception as e:
            warnings.append((kw, f"profile {act} 失败: {e}"))
    return n


def _fix_csa(ds: pydicom.Dataset, uid_map: UidMap) -> tuple[int, list[str]]:
    """CSA 私有块内厂商 UID 等长替换"""
    from pydicom.tag import Tag
    total = 0
    errors = []
    for (g, e) in CSA_TAGS:
        tag = Tag(g, e)
        if tag not in ds:
            continue
        blob = bytes(ds[tag].value)
        new_blob, res = process_blob(blob, uid_map)
        if not res.length_preserved:
            errors.append(f"CSA ({g:04X},{e:04X}) 长度变化，已回滚")
            continue
        total += res.replaced
        for u in res.unmapped:
            errors.append(f"CSA 内 UID 无法映射: {u}")
        ds[tag].value = new_blob
    return total, errors


def run(src: Path, out: Path, policy: Policy,
        on_progress: Callable[[int, int, str], None] | None = None,
        dry_run: bool = False, force: bool = False) -> Summary:
    """执行脱敏。dry_run=True 时走完全流程但不写任何文件。"""
    if not dry_run:
        os.makedirs(out, exist_ok=True)
        existing = list(out.rglob("*.dcm"))
        if existing and not force:
            raise ValueError(f"输出目录已含 {len(existing)} 个 .dcm，可能与新产物混叠；请换空目录或允许覆盖(force)")

    from .audit import collect_dicom_files
    # 输出目录若嵌套在源目录内，排除其中文件，避免把自己的产物当输入（尤其 --force 重跑时）
    out_res = out.resolve()
    files = [f for f in collect_dicom_files(src)
             if not f.resolve().is_relative_to(out_res)]

    summary = Summary(src_files=len(files))
    uid_map = UidMap()
    clear_kws = policy.clear_keywords()  # 提出循环：全量 DICOM 词典扫描只做一次
    date_kws = Policy.date_keywords() if policy.date_shift else set()
    shift_map: dict[str, int] = {}
    written: set[str] = set()

    total = len(files)
    for idx, fp in enumerate(files, 1):
        if on_progress:
            on_progress(idx, total, Path(fp).name)

        try:
            ds = pydicom.dcmread(fp, force=True)
            log = []
            pid_orig = str(ds.get("PatientID", "") or "")  # 日期平移要按原始 PatientID 取偏移

            # 清空 PHI
            n_clear = _walk_clear(ds, clear_kws, log)
            summary.tags_cleared += n_clear

            # 退休曲线/叠加组（常带烧录文字）
            if policy.clear_curves:
                summary.retired_cleared += _clear_retired_groups(ds)

            # UID 重映射
            uid_kws = Policy.uid_keywords()
            n_uid = _remap_uids(ds, uid_kws, uid_map, summary.warnings)
            summary.uids_remapped += n_uid

            # CSA 私有块
            csa_n, csa_errs = _fix_csa(ds, uid_map)
            summary.csa_uids_replaced += csa_n
            summary.errors.extend([(Path(fp).name, e) for e in csa_errs])

            # 外部 profile：remove / replace / hash
            if policy.overrides:
                _apply_overrides(ds, policy.overrides, summary.warnings)

            # 日期平移（仅 A 保守；B 已清空日期）
            if policy.date_shift and policy.profile == Profile.Conservative:
                off = _date_offset(pid_orig, policy.max_shift_days)
                n_d = _shift_dates(ds, date_kws, off)
                summary.dates_shifted += n_d
                if n_d:
                    shift_map[hashlib.sha256(pid_orig.encode("utf-8")).hexdigest()[:16]] = off

            # 审计标记（无条件写入，下游靠它识别已脱敏）
            ds.PatientIdentityRemoved = "YES"
            ds.DeidentificationMethod = policy.profile.method_text

            # 输出：镜像源目录结构；目录名若是已知旧 UID（按检查号/StudyUID 分目录的导出），
            # 同步换成新 UID，否则目录名会把原 UID 泄露出去
            rel = Path(fp).relative_to(src)
            rel_dir = Path(*(uid_map.get(p) or p for p in rel.parent.parts))
            if policy.rename_files:
                name = f"{ds.SOPInstanceUID}.dcm"
            else:
                name = rel.name  # --keep-filename：保持原名（⚠ 文件名可能泄露）
            out_rel = rel_dir / name
            key = out_rel.as_posix()
            if key in written:
                summary.errors.append((str(rel), f"输出名冲突: {key}（重复 SOPInstanceUID），已跳过"))
                continue
            written.add(key)
            out_path = out / out_rel
            if not dry_run:
                out_path.parent.mkdir(parents=True, exist_ok=True)
                ds.save_as(str(out_path), write_like_original=False)
            summary.out_files += 1

            if policy.rename_files and name != rel.name:
                summary.renamed_files += 1

        except Exception as e:
            summary.errors.append((Path(fp).name, f"{type(e).__name__}: {e}"))

    # UID 映射表
    summary.uid_map_size = uid_map.size
    if dry_run:
        return summary
    uid_map_path = out / "uid_map.json"
    with open(uid_map_path, 'w', encoding='utf-8') as fh:
        json.dump(uid_map.mapping, fh, ensure_ascii=False, indent=2)

    if policy.date_shift and policy.profile == Profile.Conservative:
        (out / "shift_map.json").write_text(
            json.dumps(shift_map, ensure_ascii=False, indent=2), encoding="utf-8")

    # XML 侧车：全部处理；UID 按词边界整体替换，防止短 UID 截坏长 UID
    # 只匹配叶子属性（内容不含 <Attribute），否则父级 SQ 的匹配会把第一个子属性整个吞掉
    pat = re.compile(r'<Attribute Tag="([0-9A-Fa-f]{8})" VR="([A-Z]{2})">((?:(?!<Attribute)[\s\S])*?)</Attribute>')
    from pydicom.datadict import dictionary_keyword
    from .policy import is_retired_overlay_group

    def repl(m):
        # 与 DICOM 同一套清空规则（标签号→关键词），性别/年龄/体重/日期/姓名随策略清；
        # 曲线/叠加组按 group 判定（同 DICOM 侧）
        tag_int = int(m.group(1), 16)
        if dictionary_keyword(tag_int) in clear_kws or (
                policy.clear_curves and is_retired_overlay_group(tag_int >> 16)):
            return f'<Attribute Tag="{m.group(1)}" VR="{m.group(2)}"></Attribute>'
        return m.group(0)
    xml_files = [xf for xf in
                 sorted(glob.glob(str(src / "**" / "*.xml"), recursive=True))
                 if not Path(xf).resolve().is_relative_to(out_res)]
    for i, xf in enumerate(xml_files, 1):
        with open(xf, 'r', encoding='utf-8-sig') as fh:
            raw = fh.read()
        mapping = uid_map.mapping
        if mapping:
            uid_pat = re.compile(r'\b(?:' + '|'.join(sorted(map(re.escape, mapping), key=len, reverse=True)) + r')\b')
            raw = uid_pat.sub(lambda m: mapping[m.group(0)], raw)
        raw = pat.sub(repl, raw)
        # 侧车输出同样镜像目录结构（deid_N.xml 命名，原文件名可能是 UID）
        xrel = Path(xf).relative_to(src)
        xdir = Path(*(uid_map.get(p) or p for p in xrel.parent.parts))
        out_x = out / xdir / f"deid_{i}.xml"
        out_x.parent.mkdir(parents=True, exist_ok=True)
        with open(out_x, 'w', encoding='utf-8') as fh:
            fh.write(raw)

    return summary