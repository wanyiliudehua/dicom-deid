"""脱敏策略定义（A 保守 / B 激进）"""
from __future__ import annotations
import json
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path


def is_retired_overlay_group(group: int) -> bool:
    """退休的曲线 (5000-50FF) / 叠加 (6000-60FF) 组——常带烧录文字/标注，默认清除。"""
    return (group & 0xFF00) in (0x5000, 0x6000)


def _audit_flagged_keywords() -> set[str]:
    """与审计同一判定规则（关键词命中且不在误报白名单）——
    审计认定的 PHI 必须被脱敏清除，判定规则只维护 audit.py 一处。"""
    from pydicom.datadict import keyword_dict
    from .audit import PHI_KEYWORDS, FALSE_POSITIVES
    return {kw for kw in keyword_dict
            if any(k in kw.lower() for k in PHI_KEYWORDS) and kw not in FALSE_POSITIVES}


class Profile(Enum):
    """A 保守：保留性别/年龄/身高体重/日期 | B 激进：全部清除"""
    Conservative = "a"
    Aggressive = "b"

    @classmethod
    def from_str(cls, s: str) -> "Profile":
        m = s.strip().lower()
        if m in ("a", "conservative", "保守"):
            return cls.Conservative
        if m in ("b", "aggressive", "激进"):
            return cls.Aggressive
        raise ValueError(f"未知策略 '{s}'，可选: a / b")

    @property
    def label(self) -> str:
        return {"a": "A 保守", "b": "B 激进"}[self.value]

    @property
    def method_text(self) -> str:
        if self == Profile.Conservative:
            return "Hermes Basic Profile A: ids cleared, clinical kept, UID remap"
        return "Hermes Basic Profile B: all identifiers cleared, UID remap"


# ---- 两档都清的标签 ----
_BASE_CLEAR = [
    # 患者标识
    "PatientName", "PatientID", "PatientBirthDate",
    "OtherPatientIDs", "OtherPatientNames", "PatientAddress",
    "PatientTelephoneNumbers", "PatientBirthName", "PatientMotherBirthName",
    # 检查/机构标识
    "AccessionNumber", "StudyID", "InstitutionName", "InstitutionAddress",
    "InstitutionalDepartmentName", "InstitutionCodeSequence",
    "StationName", "DeviceSerialNumber", "SecondaryCaptureDeviceID", "StudyDescription",
    # 人员姓名
    "ReferringPhysicianName", "PerformingPhysicianName", "OperatorsName",
    "PhysiciansOfRecord", "NameOfPhysiciansReadingStudy", "RequestingPhysician",
    "ReferringPhysicianAddress", "ReferringPhysicianTelephoneNumbers",
    # 流程标识
    "PerformedProcedureStepID", "PerformedProcedureStepDescription",
    "PerformedStationName", "ScheduledProcedureStepID",
    "ScheduledPerformingPhysicianName", "ScheduledStationName",
    "ScheduledProcedureStepDescription", "ScheduledProcedureStepLocation",
    "RequestedProcedureID", "RequestedProcedureDescription",
    "CommentsOnThePerformedProcedureStep",
    "PlacerOrderNumberImagingServiceRequest",
    "FillerOrderNumberImagingServiceRequest",
    "AdmissionID", "CurrentPatientLocation", "RequestingService",
    "OrderCallbackPhoneNumber", "PersonAddress", "PersonTelephoneNumbers",
]

# ---- B 激进额外清：临床身份属性 + 全部日期时间 ----
_AGGRESSIVE_EXTRA = {
    "PatientSex", "PatientAge", "PatientSize", "PatientWeight",
    "StudyDate", "StudyTime", "SeriesDate", "SeriesTime",
    "ContentDate", "ContentTime", "AcquisitionDate", "AcquisitionTime",
    "AcquisitionDateTime", "InstanceCreationDate", "InstanceCreationTime",
    "InstanceCreationDateTime",
}


@dataclass
class Policy:
    profile: Profile
    rename_files: bool = True
    clear_curves: bool = True          # 清除退休曲线/叠加组（5000/6000 组）
    date_shift: bool = False           # 日期整体前移（保持时序）
    max_shift_days: int = 3650         # 日期偏移上限（天）
    overrides: dict | None = None      # 外部 profile：{keyword: TagRule}

    def clear_keywords(self) -> set[str]:
        # 审计判定的 PHI 全部清除（含 ImageComments/AdditionalPatientHistory 等自由文本），
        # 再按策略保留 kept_clinical——审计报警的字段绝不允许留在产物里
        ks = set(_BASE_CLEAR) | _audit_flagged_keywords()
        if self.profile == Profile.Aggressive:
            ks |= _AGGRESSIVE_EXTRA
        ks -= set(self.kept_clinical(self.profile))
        if self.overrides:
            for kw, rule in self.overrides.items():
                act = getattr(rule, "action", rule)
                if act == "clear":
                    ks.add(kw)
                elif act in ("keep", "remove", "replace", "hash"):
                    ks.discard(kw)
        return ks

    @staticmethod
    def date_keywords() -> set[str]:
        """参与日期平移的 DA/DT 关键词（A 保留日期时用于平移；B 下日期已清空不适用）。"""
        return {
            "PatientBirthDate", "StudyDate", "SeriesDate", "AcquisitionDate",
            "ContentDate", "InstanceCreationDate", "AcquisitionDateTime",
            "InstanceCreationDateTime", "PerformedProcedureStepStartDate",
            "PerformedProcedureStepEndDate", "ScheduledProcedureStepStartDate",
            "ScheduledProcedureStepEndDate",
        }

    # ---- 需要长度保持重映射的 UID 标签 ----
    @staticmethod
    def uid_keywords() -> set[str]:
        return {
            "StudyInstanceUID", "SeriesInstanceUID", "SOPInstanceUID",
            "FrameOfReferenceUID", "ReferencedSOPInstanceUID",
            "ReferencedSOPInstanceUIDInFile", "ReferencedFrameOfReferenceUID",
            "ReferencedStudyInstanceUID", "ReferencedSeriesInstanceUID",
            "RelatedFrameOfReferenceUID", "ConcatenationUID",
            "SynchronizationFrameOfReferenceUID", "MediaStorageSOPInstanceUID",
            # 厂商/设备创建的 UID（旧版遗漏，会在产物里残留设备与厂商前缀）
            # UID (0040,A124) 是 SR ContentSequence 里的 UIDREF 内容项
            "UID", "InstanceCreatorUID", "CreatorVersionUID",
            "OriginalSpecializedSOPClassUID",
        }

    @staticmethod
    def kept_clinical(profile: Profile) -> list[str]:
        if profile == Profile.Conservative:
            return [
                "PatientSex", "PatientAge", "PatientSize", "PatientWeight",
                "BodyPartExamined", "StudyDate", "StudyTime", "SeriesDate",
                "SeriesTime", "SeriesDescription", "Modality",
            ]
        return ["BodyPartExamined", "SeriesDescription", "Modality"]

# ---- 外部 profile（JSON）：按标签覆盖 A/B 策略 ----

PROFILE_ACTIONS = {"clear", "keep", "remove", "replace", "hash"}


@dataclass
class TagRule:
    """外部 profile 的一条标签规则。"""
    action: str
    value: str = ""
    length: int = 0


def load_profile_file(path) -> dict[str, TagRule]:
    """读取并校验 profile JSON：{"version": 1, "actions": {<Keyword>: "clear"|{...}}}。"""
    from pydicom.datadict import keyword_dict
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("profile 顶层必须是 JSON 对象")
    acts = raw.get("actions", raw)
    if not isinstance(acts, dict):
        raise ValueError("actions 必须是对象：{关键词: 动作}")
    out: dict[str, TagRule] = {}
    for kw, spec in acts.items():
        if kw not in keyword_dict:
            raise ValueError(f"未知的 DICOM 标签关键词: {kw}")
        if isinstance(spec, str):
            action, value, length = spec, "", 0
        elif isinstance(spec, dict):
            action = str(spec.get("action", ""))
            value = str(spec.get("value", "") or "")
            length = int(spec.get("length", 0) or 0)
        else:
            raise ValueError(f"{kw}: 动作必须是字符串或对象")
        if action not in PROFILE_ACTIONS:
            raise ValueError(f"{kw}: 未知动作 {action!r}（可选 {'/'.join(sorted(PROFILE_ACTIONS))}）")
        out[kw] = TagRule(action=action, value=value, length=length)
    return out


def phi_keep_conflicts(overrides: dict[str, TagRule], profile: "Profile | None" = None) -> list[str]:
    """profile 里"keep"了审计判定的 PHI 字段 → 需 --force-keep-phi 才放行。

    传 profile 时，只报"该策略本来会清掉"的字段（A 策略合法保留的性别/年龄等不算新增保留），
    这样导出的 A/B profile 回读时不会误报。
    """
    from .audit import PHI_KEYWORDS, FALSE_POSITIVES
    base = Policy(profile=profile).clear_keywords() if profile is not None else None
    bad = []
    for kw, rule in overrides.items():
        if rule.action != "keep":
            continue
        if kw in FALSE_POSITIVES or not any(k in kw.lower() for k in PHI_KEYWORDS):
            continue
        if base is not None and kw not in base:
            continue
        bad.append(kw)
    return sorted(bad)


def export_profile_dict(policy: "Policy") -> dict:
    """导出当前生效策略为 profile JSON（可被 load_profile_file 回读，round-trip）。"""
    actions: dict[str, object] = {}
    for kw in sorted(policy.clear_keywords()):
        actions[kw] = "clear"
    for kw in sorted(set(policy.kept_clinical(policy.profile))):
        actions.setdefault(kw, "keep")
    if policy.overrides:
        for kw, rule in policy.overrides.items():
            if rule.action == "replace":
                actions[kw] = {"action": "replace", "value": rule.value}
            elif rule.action == "hash":
                actions[kw] = {"action": "hash", "length": rule.length}
            else:
                actions[kw] = rule.action
    return {"version": 1, "profile": policy.profile.value, "actions": actions}
