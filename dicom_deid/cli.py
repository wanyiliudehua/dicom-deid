"""DICOM 脱敏工具 —— 命令行入口

用法概览：
    dicom-deid audit  <DICOM目录>                  只读 PHI 审计
    dicom-deid deid   <源目录> <输出目录> -p a|b    脱敏（策略必选：a 保守 / b 激进）
    dicom-deid tui                                 交互式 TUI
    dicom-deid serve [--port N]                    REST API 服务
    dicom-deid                                     无参数 = 交互向导（选功能 → 选策略）

退出码：0 = 成功/洁净；1 = 完成但有发现（审计查到 PHI、存在未检查的非 DICOM 文件、脱敏有错误）；2 = 出错或中止
"""
from __future__ import annotations

import argparse
import dataclasses
import json
import sys
from pathlib import Path

from .policy import Policy, Profile

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2


def _progress(quiet: bool):
    if quiet:
        return None

    def cb(i: int, total: int, name: str):
        print(f"\r  [{i}/{total}] {name[:60]:<60}", end="", flush=True)
        if i >= total:
            print()
    return cb


# ---------------------------------------------------------------- audit

def _audit_dict(rep) -> dict:
    return {
        "dir": rep.dir,
        "file_count": rep.file_count,
        "parse_errors": [{"file": f, "error": e} for f, e in rep.parse_errors],
        "phi_tags": {k: dataclasses.asdict(v) for k, v in rep.phi_tags.items()},
        "person_names": {k: dataclasses.asdict(v) for k, v in rep.person_names.items()},
        "private_tags": sorted(rep.private_tags),
        "private_vendor_uids": rep.private_vendor_uids,
        "filename_leaks": [{"file": f, "needle": n} for f, n in rep.filename_leaks],
        "dir_leaks": [{"dir": d, "needle": n} for d, n in rep.dir_leaks],
        "retired_overlays": rep.retired_overlays,
        "consistency": dataclasses.asdict(rep.consistency),
    }


def _warn_skipped(src: Path, collected) -> list[str]:
    """目录里有非 DICOM 文件被跳过时明确警告（如裸 .jp2 图像）——
    静默跳过会让用户以为'无法识别/没处理'，而这些文件的文件名可能就是泄露。"""
    from .audit import SIDECAR_EXTS
    got = {p.resolve() for p in collected}
    skipped = [p.relative_to(src).as_posix() for p in sorted(Path(src).rglob("*"))
               if p.is_file() and p.resolve() not in got
               and p.suffix.lower() not in SIDECAR_EXTS]
    if skipped:
        print(f"⚠ 跳过 {len(skipped)} 个非 DICOM 文件 —— 本工具仅支持 DICOM 原图；"
              f"裸图像（.jp2/.png 等）无元数据可脱敏，本工具不改动它们。"
              f"文件名或像素内若含患者信息（如烧录文字的报告单），"
              f"需另行做文件名改名/像素级遮盖后再外发:")
        for n in skipped[:10]:
            print(f"      {n}")
        if len(skipped) > 10:
            print(f"      ... 共 {len(skipped)} 个")
    return skipped


def cmd_audit(args) -> int:
    from . import audit
    src = Path(args.directory)
    if not src.is_dir():
        print(f"错误：目录不存在 {src}", file=sys.stderr)
        return EXIT_ERROR

    print(f"[审计] 只读扫描 {src}")
    skipped = _warn_skipped(src, audit.collect_dicom_files(src))
    rep = audit.run(src, on_progress=_progress(args.quiet),
                    extra_needles=tuple(args.needle or ()))
    print(f"  文件数           : {rep.file_count}")
    print(f"  解析失败         : {len(rep.parse_errors)}")
    print(f"  PHI 标签种类     : {len(rep.phi_tags)}")
    for kw, info in sorted(rep.phi_tags.items()):
        print(f"      {info.tag} {info.vr:<3} {kw:<40} x{info.count}  样例: {info.samples[0] if info.samples else ''}")
    print(f"  PN 姓名字段      : {len(rep.person_names)}")
    for kw, info in sorted(rep.person_names.items()):
        print(f"      {info.tag} {info.vr:<3} {kw:<40} x{info.count}  样例: {info.samples[0] if info.samples else ''}")
    print(f"  私有标签         : {len(rep.private_tags)}  {' '.join(sorted(rep.private_tags)[:8])}{' ...' if len(rep.private_tags) > 8 else ''}")
    print(f"  私有块内厂商 UID : {len(rep.private_vendor_uids)} 个（共 {sum(rep.private_vendor_uids.values())} 处）")
    for uid, cnt in sorted(rep.private_vendor_uids.items())[:5]:
        print(f"      {uid}  x{cnt}")
    print(f"  文件名泄露       : {len(rep.filename_leaks)}")
    for f, n in rep.filename_leaks[:5]:
        print(f"      {f}  命中 '{n}'")
    print(f"  目录名泄露       : {len(rep.dir_leaks)}")
    for d, n in rep.dir_leaks[:5]:
        print(f"      {d}/  命中 '{n}'")
    print(f"  曲线/叠加组      : {len(rep.retired_overlays)} 个标签（共 {sum(rep.retired_overlays.values())} 处）")
    for tg, cnt in sorted(rep.retired_overlays.items())[:5]:
        print(f"      {tg}  x{cnt}（退休组常带烧录文字）")
    c = rep.consistency
    print(f"  一致性           : PatientID={c.patient_ids} PatientName={c.patient_names}")
    print(f"                     Accession={c.accession_numbers} Study={c.study_uids} Series={c.series_uids} SOP={c.sop_uids}")

    if args.json:
        Path(args.json).write_text(
            json.dumps(_audit_dict(rep), ensure_ascii=False, indent=2),
            encoding="utf-8")
        print(f"  报告已写入       : {args.json}")

    pf = getattr(args, "profile_file", None)
    if pf:
        from .policy import load_profile_file, phi_keep_conflicts
        try:
            raw = Path(pf).read_text(encoding="utf-8")
            j = json.loads(raw)
            prof_s = j.get("profile") if isinstance(j, dict) else None
            prof = Profile.from_str(prof_s) if prof_s else None
            bad = phi_keep_conflicts(load_profile_file(pf), prof)
        except Exception as e:
            print(f"错误：profile 文件无效: {e}", file=sys.stderr)
            return EXIT_ERROR
        if bad:
            print("⚠ profile 将保留审计判定的 PHI 字段: " + ", ".join(bad))

    findings = bool(rep.phi_tags or rep.person_names or rep.filename_leaks
                    or rep.dir_leaks or rep.retired_overlays
                    or rep.private_vendor_uids or rep.parse_errors)
    if findings:
        print("结论：发现 PHI/泄露风险，脱敏前请先确认策略。")
        return EXIT_FINDINGS
    if skipped:
        print(f"结论：已扫描的 DICOM 文件内未发现 PHI；"
              f"{len(skipped)} 个非 DICOM 文件不在检查范围"
              f"（仅支持 DICOM 原图，其文件名/像素可能仍含患者信息，见上方警告）。")
        return EXIT_FINDINGS
    print("结论：未发现 PHI。")
    return EXIT_OK


# ---------------------------------------------------------------- deid

def _print_plan(src: Path, out: Path, profile: Profile, rename: bool, dry_run: bool,
                clear_curves: bool = True, date_shift: bool = False,
                max_shift_days: int = 3650) -> None:
    kept = Policy.kept_clinical(profile)
    print(f"[脱敏] {'试运行(dry-run，不写文件)' if dry_run else '执行'}")
    print(f"  源目录   : {src}")
    print(f"  输出目录 : {out}")
    print(f"  策略     : {profile.label}  ({profile.method_text})")
    print(f"  清空     : 姓名/ID/生日/检查号/机构/设备序列号/人员姓名/流程标识"
          + ("" if profile == Profile.Conservative else "，以及 性别/年龄/身高体重/全部日期时间"))
    print(f"  保留     : {'、'.join(kept)}")
    print("  UID      : 长度保持重映射（含嵌套 SQ、CSA 私有块等长替换）")
    print(f"  文件名   : {'按新 SOPInstanceUID 重命名' if rename else '保持原名（⚠ 仍可能泄露设备序列号）'}")
    print("  目录结构 : 镜像源目录（旧 UID 命名的目录同步换成新 UID）")
    print(f"  曲线/叠加: {'清除（5000/6000 组，--keep-curves 保留）' if clear_curves else '保留（--keep-curves）'}")
    if date_shift:
        if profile == Profile.Conservative:
            print(f"  日期平移 : 按 PatientID 哈希整体前移 ≤{max_shift_days} 天（保持时序）")
        else:
            print("  日期平移 : B 策略已清空日期，忽略 --date-shift")
    print("  标记     : PatientIdentityRemoved=YES + DeidentificationMethod")


def cmd_deid(args) -> int:
    from . import deid
    src, out = Path(args.src), Path(args.out)
    if not src.is_dir():
        print(f"错误：源目录不存在 {src}", file=sys.stderr)
        return EXIT_ERROR
    if src.resolve() == out.resolve():
        print("错误：输出目录不能与源目录相同（覆盖原数据是独立的高危流程，不在此命令内做）。",
              file=sys.stderr)
        return EXIT_ERROR
    try:
        profile = Profile.from_str(args.profile)
    except ValueError as e:
        print(f"错误：{e}", file=sys.stderr)
        return EXIT_ERROR

    keep_curves = getattr(args, "keep_curves", False)
    date_shift = getattr(args, "date_shift", False)
    max_shift_days = getattr(args, "max_shift_days", 3650)
    profile_file = getattr(args, "profile_file", None)

    overrides = None
    if profile_file:
        from .policy import load_profile_file, phi_keep_conflicts
        try:
            overrides = load_profile_file(profile_file)
        except Exception as e:
            print(f"错误：profile 文件无效: {e}", file=sys.stderr)
            return EXIT_ERROR
        bad = phi_keep_conflicts(overrides, profile)
        if bad and not getattr(args, "force_keep_phi", False):
            print("错误：profile 试图保留审计判定的 PHI 字段: " + ", ".join(bad)
                  + "（确需保留请加 --force-keep-phi；审计仍会报出）", file=sys.stderr)
            return EXIT_ERROR
        if bad:
            print("⚠ --force-keep-phi：以下 PHI 字段将被保留（审计仍会报）: " + ", ".join(bad))

    rename = not args.keep_filename
    _print_plan(src, out, profile, rename, args.dry_run,
                clear_curves=not keep_curves, date_shift=date_shift,
                max_shift_days=max_shift_days)
    from .audit import collect_dicom_files
    _warn_skipped(src, collect_dicom_files(src))

    if not args.dry_run and not args.yes:
        if not sys.stdin.isatty():
            print("错误：非交互环境请显式加 --yes 确认（脱敏写出文件不可逆）。", file=sys.stderr)
            return EXIT_ERROR
        try:
            ans = input("确认执行？[y/N] ").strip().lower()
        except EOFError:
            print("错误：输入流已关闭，无法确认。请加 --yes。", file=sys.stderr)
            return EXIT_ERROR
        if ans not in ("y", "yes"):
            print("已中止，未写任何文件。")
            return EXIT_ERROR

    policy = Policy(profile=profile, rename_files=rename,
                    clear_curves=not keep_curves, date_shift=date_shift,
                    max_shift_days=max_shift_days, overrides=overrides)
    try:
        s = deid.run(src, out, policy, on_progress=_progress(args.quiet),
                     dry_run=args.dry_run, force=args.force)
    except ValueError as e:
        print(f"错误：{e}", file=sys.stderr)
        return EXIT_ERROR
    print(f"  源文件/出文件    : {s.src_files} / {s.out_files}")
    print(f"  清空标签         : {s.tags_cleared}")
    print(f"  曲线/叠加清除    : {s.retired_cleared}")
    if s.dates_shifted or date_shift:
        print(f"  日期平移         : {s.dates_shifted} 个元素")
    print(f"  UID 重映射       : {s.uids_remapped}（映射表 {s.uid_map_size} 条）")
    print(f"  CSA 内替换       : {s.csa_uids_replaced}")
    print(f"  重命名文件       : {s.renamed_files}")
    print(f"  错误             : {len(s.errors)}")
    for f, e in s.errors[:10]:
        print(f"      {f}: {e}")
    if s.warnings:
        print(f"  提示(非法 UID 已置空): {len(s.warnings)}")
        for kw, v in s.warnings[:10]:
            print(f"      {kw}: {v!r} 不是合法 UID，且无法等长重映射 → 已置空")
    if not args.dry_run:
        print(f"  产物目录         : {out}（含 uid_map.json）")

    if args.json:
        Path(args.json).write_text(
            json.dumps(dataclasses.asdict(s), ensure_ascii=False, indent=2),
            encoding="utf-8")

    if profile == Profile.Conservative:
        print("⚠ 合规提示：A 保守策略保留了 性别+年龄+检查日期，小范围内仍可能被反推身份；"
              "公开发布数据集请改用 B 激进策略。脱敏 ≠ 可随意外发。")
    if s.errors:
        return EXIT_FINDINGS
    return EXIT_OK


# ---------------------------------------------------------------- tui / serve

def cmd_tui(_args) -> int:
    from .tui import DicomDeidApp
    DicomDeidApp().run()
    return EXIT_OK


def cmd_serve(args) -> int:
    try:
        import uvicorn
        from .api import app
    except ImportError as e:
        print(f"❌ serve 缺少 API 依赖（{e}）。安装可选组后重试：",
              file=sys.stderr)
        print("   pip install \"dicom-deid[api]\"   # 即 fastapi/uvicorn/python-multipart",
              file=sys.stderr)
        return EXIT_ERROR
    if args.host not in ("127.0.0.1", "localhost", "::1") and not args.root:
        print("错误：非本机监听必须用 --root 限定可访问目录，否则任意路径可被读写。",
              file=sys.stderr)
        return EXIT_ERROR
    app.state.allowed_roots = [Path(r).resolve() for r in args.root] if args.root else None
    print(f"DICOM-DeID API: http://{args.host}:{args.port}")
    uvicorn.run(app, host=args.host, port=args.port)
    return EXIT_OK


# ---------------------------------------------------------------- profile (R3)

def cmd_profile(args) -> int:
    """导出 / 校验外部 JSON profile。"""
    from .policy import Profile, Policy, export_profile_dict, load_profile_file, phi_keep_conflicts
    sub = getattr(args, "profile_cmd", None)
    if sub == "export":
        try:
            prof = Profile.from_str(args.profile)
        except ValueError as e:
            print(f"错误：{e}", file=sys.stderr)
            return EXIT_ERROR
        data = export_profile_dict(Policy(profile=prof))
        txt = json.dumps(data, ensure_ascii=False, indent=2)
        if getattr(args, "output", None) and args.output != "-":
            Path(args.output).write_text(txt, encoding="utf-8")
            print(f"profile 已导出: {args.output}（{len(data['actions'])} 条动作）")
        else:
            print(txt)
        return EXIT_OK
    if sub == "check":
        try:
            ov = load_profile_file(args.file)
        except Exception as e:
            print(f"错误：{e}", file=sys.stderr)
            return EXIT_ERROR
        bad = phi_keep_conflicts(ov)
        try:
            j = json.loads(Path(args.file).read_text(encoding="utf-8"))
            prof_s = j.get("profile") if isinstance(j, dict) else None
            if prof_s:
                bad = phi_keep_conflicts(ov, Profile.from_str(prof_s))
        except Exception:
            pass
        print(f"profile 有效: {len(ov)} 条动作")
        if bad:
            print("⚠ 将保留审计判定的 PHI 字段: " + ", ".join(bad))
        return EXIT_OK
    print("用法: dicom-deid profile export -p a|b [-o FILE] | dicom-deid profile check FILE", file=sys.stderr)
    return EXIT_ERROR


# ---------------------------------------------------------------- 向导

def _ask(prompt: str, valid: dict[str, str] | None = None, hint: str | None = None) -> str:
    """交互询问；valid = 输入值 -> 归一值；hint = 方括号内显示文案"""
    if valid:
        hint = hint or " / ".join(valid.keys())
        while True:
            ans = input(f"{prompt} [{hint}]: ").strip()
            for k, v in valid.items():
                if ans.lower() in (k.lower(), v.lower()):
                    return v
            print(f"  请输入: {hint}")
    return input(f"{prompt}: ").strip()


def wizard() -> int:
    print("=" * 60)
    print("  DICOM 脱敏工具 —— 交互向导")
    print("=" * 60)
    func = _ask("① 选择功能",
                {"1": "audit", "审计": "audit", "2": "deid", "脱敏": "deid"},
                hint="1 审计/ 2 脱敏")
    if func == "audit":
        d = _ask("② DICOM 目录")
        return cmd_audit(argparse.Namespace(directory=d, json=None, needle=None, quiet=False))
    prof = _ask("② 选择策略（A 保守=保留性别/年龄/日期，B 激进=全部清除）",
                {"A": "a", "B": "b"})
    src = _ask("③ 源目录")
    out = _ask("④ 输出目录")
    return cmd_deid(argparse.Namespace(
        src=src, out=out, profile=prof, keep_filename=False,
        dry_run=False, yes=False, force=False, quiet=False, json=None))


# ---------------------------------------------------------------- parser

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="dicom-deid",
        description="DICOM 医学影像脱敏工具（功能 = 子命令，策略 = -p a/b）。"
                    "⚠ 仅支持 DICOM 原图（.dcm 及各种扩展名/无前导均可），"
                    "不支持裸图像格式（.jp2/.png/.jpg 等）——此类文件无元数据可脱敏，"
                    "像素内烧录的信息无法处理。",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="示例:\n"
               "  dicom-deid audit D:\\data\\study1\n"
               "  dicom-deid deid  D:\\data\\study1 D:\\data\\study1_deid -p a --dry-run\n"
               "  dicom-deid deid  D:\\data\\study1 D:\\data\\study1_deid -p b --yes\n",
    )
    sub = p.add_subparsers(dest="command")

    pa = sub.add_parser("audit", help="只读 PHI 审计（策略无关）")
    pa.add_argument("directory", help="DICOM 目录")
    pa.add_argument("--json", metavar="FILE", help="报告另存为 JSON")
    pa.add_argument("--needle", action="append", metavar="STR",
                    help="追加文件名泄露特征串（可多次）")
    pa.add_argument("--profile-file", metavar="FILE",
                    help="检查 profile 是否会保留审计判定的 PHI 字段（仅提示，不改变审计）")
    pa.add_argument("-q", "--quiet", action="store_true", help="不显示逐文件进度")
    pa.set_defaults(func=cmd_audit)

    pd = sub.add_parser("deid", help="脱敏（必须显式指定策略）")
    pd.add_argument("src", help="源目录（只读，不会被修改）")
    pd.add_argument("out", help="输出目录（建议为空目录）")
    pd.add_argument("-p", "--profile", required=True, metavar="P",
                    help="脱敏策略：a/conservative/保守 或 b/aggressive/激进")
    pd.add_argument("--keep-filename", action="store_true",
                    help="不按新 SOPInstanceUID 重命名（⚠ 原文件名可能泄露）")
    pd.add_argument("--keep-curves", action="store_true",
                    help="保留退休曲线/叠加组（5000/6000 组；默认清除，常带烧录文字）")
    pd.add_argument("--date-shift", action="store_true",
                    help="A 策略下按 PatientID 哈希整体前移日期（保持时序，≤--max-shift-days 天）")
    pd.add_argument("--max-shift-days", type=int, default=3650, metavar="N",
                    help="日期平移上限天数（默认 3650）")
    pd.add_argument("--profile-file", metavar="FILE",
                    help="外部 JSON profile：按标签覆盖 A/B 动作（clear/keep/remove/replace/hash）")
    pd.add_argument("--force-keep-phi", action="store_true",
                    help="允许 profile keep 审计判定的 PHI 字段（审计仍会报出）")
    pd.add_argument("--dry-run", action="store_true",
                    help="试运行：走完全部流程但不写任何文件")
    pd.add_argument("-y", "--yes", action="store_true", help="跳过确认（脚本化调用）")
    pd.add_argument("--force", action="store_true",
                    help="允许写入已含 .dcm 的输出目录")
    pd.add_argument("--json", metavar="FILE", help="摘要另存为 JSON")
    pd.add_argument("-q", "--quiet", action="store_true", help="不显示逐文件进度")
    pd.set_defaults(func=cmd_deid)

    ppr = sub.add_parser("profile", help="外部 profile：导出 / 校验")
    psub = ppr.add_subparsers(dest="profile_cmd")
    ppe = psub.add_parser("export", help="导出当前 A/B 策略为 profile JSON")
    ppe.add_argument("-p", "--profile", required=True, metavar="P")
    ppe.add_argument("-o", "--output", metavar="FILE", help="输出文件（默认标准输出）")
    ppe.set_defaults(func=cmd_profile)
    ppc = psub.add_parser("check", help="校验 profile JSON，并提示 keep 了哪些 PHI 字段")
    ppc.add_argument("file")
    ppc.set_defaults(func=cmd_profile)
    ppr.set_defaults(func=cmd_profile)

    pt = sub.add_parser("tui", help="交互式 TUI")
    pt.set_defaults(func=cmd_tui)

    ps = sub.add_parser("serve", help="启动 REST API 服务")
    ps.add_argument("--port", type=int, default=8080)
    ps.add_argument("--host", default="127.0.0.1",
                    help="监听地址（默认仅本机；对外监听时必须配 --root）")
    ps.add_argument("--root", action="append", metavar="DIR",
                    help="允许 API 访问的目录白名单（可多次）")
    ps.set_defaults(func=cmd_serve)

    return p


def _stabilize_output() -> None:
    """非 TTY（重定向/管道）输出默认按系统 locale 编码，中文工具文本里的 emoji
    （如 ⚠ U+26A0）在 GBK/cp1252 下无法编码 → 统一改 UTF-8 + 降级，绝不让编码问题崩掉 CLI。"""
    for s in (sys.stdout, sys.stderr):
        try:
            if s is not None and not s.isatty():
                s.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


def main(argv: list[str] | None = None) -> int:
    _stabilize_output()
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "command", None):
        # 无参数 = 交互向导（选功能 → 选策略）
        try:
            return wizard()
        except (KeyboardInterrupt, EOFError):
            print("\n已中止。")
            return EXIT_ERROR
    try:
        return args.func(args)
    except KeyboardInterrupt:
        print("\n已中止。", file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
