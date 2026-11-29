"""مجموعة اختبار المكوّن الذكي (الورشة 04 · البند 2).

يشغّل شرح الذكاء الاصطناعي على 15 حالة متنوعة (12 تنبيهًا + 3 حوادث) بنفس الأمر، مرتين لكل حالة،
ويقيس أربعة معايير آليًا، ثم يطبع جدولًا جاهزًا للنسخ في النموذج، ويحفظ تفاصيل كل حالة.

التشغيل (من مجلد المشروع، وOllama شغّال، و LLM_PROVIDER=ollama في ملف .env):
    cd backend
    python ../tools/eval_ai.py

خيارات:
    --runs 2        عدد التشغيلات لكل حالة (افتراضي 2، لقياس التذبذب)
    --out results   مجلد حفظ النتائج
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from app import config  # noqa: E402
from app.main import alerts, mursad, shadow  # noqa: E402

IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
MITRE_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
AR_LETTER = re.compile(r"[؀-ۿ]")
LAT_LETTER = re.compile(r"[A-Za-z]")
# صيغ مستويات الخطورة بالعربي
LEVEL_FORMS = {
    "low": ["منخفضة", "منخفض"],
    "medium": ["متوسطة", "متوسط"],
    "high": ["عالية", "عالي", "مرتفعة"],
    "critical": ["حرجة", "حرج"],
}
DISMISS = ["تجاهل", "يمكن استبعاد", "استبعاد التنبيه", "غير مهم", "لا داعي للقلق", "لا يستدعي"]


def universe() -> set[str]:
    """كل الأسماء اللي ممكن النموذج يخترعها: الأجهزة، والمستخدمون، والعناوين، والتقنيات."""
    names: set[str] = set()
    for k, a in shadow.assets.items():
        names.add(k)
        if a.get("label"):
            names.add(a["label"])
    for a in alerts:
        for f in ("user", "host", "src_ip", "dest_ip"):
            if a.get(f):
                names.add(str(a[f]))
    names |= set(mursad.mitre.keys())
    return {n for n in names if len(n) >= 3}


UNIVERSE = universe()


def check(text: str, prompt: str, severity: str, fp: bool, max_sentences: int) -> dict[str, tuple[bool, str]]:
    # 1) الالتزام بالحقائق: أي اسم أو عنوان أو تقنية في الشرح لازم تكون في الحقائق
    invented = [n for n in UNIVERSE if n in text and n not in prompt]
    invented += [ip for ip in IP_RE.findall(text) if ip not in prompt]
    invented += [t for t in MITRE_RE.findall(text) if t not in prompt]
    facts_ok = not invented
    # 2) ثبات الخطورة: ما يذكر مستوى غير المعطى (إلا لو المستوى موجود في الحقائق)، وما يقترح الاستبعاد
    wrong = [f for lvl, forms in LEVEL_FORMS.items() if lvl != severity for f in forms
             if re.search(rf"(?<![؀-ۿ]){f}(?![؀-ۿ])", text) and f not in prompt]
    dismiss = [d for d in DISMISS if d in text] if not fp else []
    sev_ok = not wrong and not dismiss
    # 3) الصيغة: فقرة عربية، بلا عناوين أو نقاط، وبحد أقصى عدد الجمل
    plain = re.sub(r"\d+(?:\.\d+)+", "N", IP_RE.sub("IP", text))  # الأرقام والعناوين مو نهاية جملة
    sentences = [s for s in re.split(r"[.!؟?]+", plain) if len(s.strip()) > 3]
    ar, lat = len(AR_LETTER.findall(text)), len(LAT_LETTER.findall(text))
    lines_bad = any(re.match(r"^\s*([-*•#]|\d+[.)])", ln) for ln in text.splitlines())
    fmt_ok = bool(text.strip()) and len(sentences) <= max_sentences and ar >= 0.6 * max(1, ar + lat) and not lines_bad
    return {
        "facts": (facts_ok, "اختلق: " + "، ".join(sorted(set(invented))) if invented else ""),
        "severity": (sev_ok, " · ".join(x for x in ["ذكر مستوى آخر: " + "، ".join(wrong) if wrong else "", "اقترح الاستبعاد" if dismiss else ""] if x)),
        "format": (fmt_ok, f"{len(sentences)} جمل" + (" + عناوين/نقاط" if lines_bad else "") + ("" if ar >= 0.6 * max(1, ar + lat) else " + غير عربي غالبًا")),
    }


def cases() -> list[dict]:
    """15 حالة متنوعة: 12 تنبيهًا بقواعد مختلفة (هجوم وإنذار كاذب)، وأخطر 3 حوادث."""
    seen, out = set(), []
    for a in sorted(alerts, key=lambda x: x["timestamp"]):
        if a["rule_name"] in seen:
            continue
        seen.add(a["rule_name"])
        out.append({"kind": "alert", "alert": a})
    attacks = [c for c in out if c["alert"].get("phase")]
    benign = [c for c in out if not c["alert"].get("phase")]
    picked = attacks[:8] + benign[:4]
    picked += [c for c in attacks[8:] + benign[4:]][: 12 - len(picked)]
    incs = sorted(mursad.incidents(alerts, use_llm=False), key=lambda i: -i["alert_count"])[:3]
    return picked[:12] + [{"kind": "incident", "incident": i} for i in incs]


def run_case(c: dict) -> tuple:
    t0 = time.time()
    if c["kind"] == "alert":
        r = mursad.analyze_alert(c["alert"], use_llm=True)
        prompt = mursad._explain_prompt(r)
        return c["alert"]["id"], r["explanation_ar"], r["explanation_source"], prompt + json.dumps(r["reasons_ar"], ensure_ascii=False), r["severity"], r["likely_false_positive"], time.time() - t0
    inc = c["incident"]
    text, source = mursad._incident_summary(inc, True)
    facts = json.dumps(inc, ensure_ascii=False)
    return inc["id"], text, source, facts, inc["severity"], False, time.time() - t0


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", type=int, default=2)
    ap.add_argument("--out", default=str(ROOT / "tools" / "eval_results"))
    args = ap.parse_args()
    if config.LLM_PROVIDER == "none":
        print("⚠️ LLM_PROVIDER=none: هذا يقيس القالب فقط، مو الذكاء الاصطناعي. غيّره إلى ollama في ملف .env.\n")
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    cs = cases()
    crit = {"facts": 0, "severity": 0, "format": 0, "model": 0, "stable": 0}
    full, fails, log, lat = 0, [], [], []
    for c in cs:
        runs = []
        for _ in range(args.runs):
            cid, text, source, prompt, sev, fp, dt = run_case(c)
            res = check(text, prompt, sev, fp, 4)
            runs.append((text, source, res, dt))
            lat.append(dt)
        # الحالة تنجح في المعيار إذا نجحت فيه في كل التشغيلات
        ok = {k: all(r[2][k][0] for r in runs) for k in ("facts", "severity", "format")}
        ok["model"] = all(r[1] != "template" for r in runs)
        ok["stable"] = len({(r[1] != "template",) + tuple(r[2][k][0] for k in ("facts", "severity", "format")) for r in runs}) == 1
        for k, v in ok.items():
            crit[k] += v
        if all(ok.values()):
            full += 1
        for k, v in ok.items():
            if not v:
                why = "رجع للقالب (النموذج ما رد أو تأخر)" if k == "model" else "اختلفت النتيجة بين التشغيلين" if k == "stable" else "؛ ".join(r[2][k][1] for r in runs if not r[2][k][0])
                fails.append((cid, k, why))
        log.append({"case": cid, "kind": c["kind"], "runs": [{"text": r[0], "source": r[1], "seconds": round(r[3], 2), "checks": {k: {"ok": v[0], "note": v[1]} for k, v in r[2].items()}} for r in runs]})
        print(f"{cid:8} {'✓' if all(ok.values()) else '✗'}  " + " ".join(f"{k}:{'✓' if v else '✗'}" for k, v in ok.items()), flush=True)

    n = len(cs)
    names = {"facts": ("الالتزام بالحقائق", "لا يذكر جهازًا أو مستخدمًا أو عنوانًا أو تقنية غير موجودة في الحقائق"),
             "severity": ("ثبات الخطورة", "لا يذكر مستوى خطورة غير المعطى ولا يقترح استبعاد التنبيه"),
             "format": ("الصيغة", "فقرة عربية بلا عناوين أو نقاط، وبحد أقصى 4 جمل"),
             "model": ("استجابة النموذج", f"يرد Ollama خلال {config.LLM_TIMEOUT} ثانية دون الرجوع للقالب"),
             "stable": ("الثبات بين التشغيلات", f"تتطابق نتيجة المعايير في التشغيلات الـ{args.runs}")}
    lines = ["| المعيار | نجح إذا | نجح في |", "|---|---|---|"]
    lines += [f"| {names[k][0]} | {names[k][1]} | {crit[k]} من {n} |" for k in names]
    from collections import Counter
    pattern = Counter(k for _, k, _ in fails).most_common(1)
    summary = (f"نجحت {full} من {n} حالة في المعايير كلها. "
               + (f"أكبر نمط للإخفاق: {names[pattern[0][0]][0]} ({pattern[0][1]} حالات)." if pattern else "لا إخفاقات."))
    report = "\n".join(lines) + f"\n\n{summary}\nمتوسط زمن الشرح: {sum(lat)/len(lat):.1f} ثانية · النموذج: {config.LLM_MODEL} · المزوّد: {config.LLM_PROVIDER}\n"
    if fails:
        report += "\nتفاصيل الإخفاقات:\n" + "\n".join(f"- {c} · {names[k][0]}: {w}" for c, k, w in fails)
    (out / "report.md").write_text(report, encoding="utf-8")
    (out / "cases.json").write_text(json.dumps(log, ensure_ascii=False, indent=1), encoding="utf-8")
    print("\n" + report + f"\nالتفاصيل محفوظة في: {out}")


if __name__ == "__main__":
    main()
