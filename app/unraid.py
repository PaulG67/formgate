import os
import re
from pathlib import Path
from xml.etree import ElementTree

from app.logins import LOGIN_PRESETS, PRESET_MARKS


class UnraidError(ValueError):
    pass


def templates_dir() -> Path:
    raw = (os.environ.get("UNRAID_TEMPLATES") or "/unraid/templates").strip()
    path = Path(raw)
    folded = str(path).replace("\\", "/").lower()
    if (
        not path.is_absolute()
        or "\x00" in raw
        or any(part == ".." for part in path.parts)
        or folded in ("/", "/config", "/proc", "/sys")
        or folded.startswith("/proc/")
        or folded.startswith("/sys/")
        or "docker.sock" in folded
    ):
        raise UnraidError("Der Vorlagenordner ist ungültig.")
    return path


def scan_templates(directory: Path) -> dict:
    root = directory.resolve()
    config = Path(os.environ.get("CONFIG_DIR", "/config")).resolve()
    try:
        root.relative_to(config)
    except ValueError:
        inside_config = False
    else:
        inside_config = True
    if inside_config or not root.is_dir():
        raise UnraidError("Der Vorlagenordner von Unraid ist nicht eingebunden. In der Containervorlage den Pfad setzen und Apply wählen.")
    found = []
    unknown = []
    seen = set()
    files = [item for item in root.iterdir() if item.is_file() and item.suffix.lower() == ".xml"]
    for item in sorted(files, key=lambda entry: entry.name.lower())[:300]:
        try:
            item.resolve().relative_to(root)
        except (OSError, ValueError):
            continue
        try:
            if item.stat().st_size > 200_000:
                continue
            name, image = _template_identity(item)
        except (OSError, ElementTree.ParseError, ValueError):
            continue
        if not name or _is_self(name, image):
            continue
        key = (name.lower(), image.lower())
        if key in seen:
            continue
        seen.add(key)
        ids = _preset_ids(name, image)
        if ids:
            found.append({"name": name, "image": image, "ids": ids, "labels": _labels(ids)})
        elif len(unknown) < 40:
            unknown.append({"name": name, "image": image})
    order = {item["id"]: index for index, item in enumerate(LOGIN_PRESETS)}
    ids = sorted({preset_id for item in found for preset_id in item["ids"]}, key=lambda preset_id: order.get(preset_id, 999))
    return {"ids": ids, "found": found, "unknown": unknown}


def _is_self(name: str, image: str) -> bool:
    text = f"{name} {image}".lower()
    return _has_mark(text, "formgate")


def _preset_ids(name: str, image: str) -> list[str]:
    text = f"{name} {image}".lower()
    ids = []
    for item in LOGIN_PRESETS:
        marks = PRESET_MARKS.get(item["id"]) or ()
        if any(_has_mark(text, mark) for mark in marks):
            ids.append(item["id"])
    return ids


def _has_mark(text: str, mark: str) -> bool:
    return re.search(rf"(?<![a-z0-9]){re.escape(mark.lower())}(?![a-z0-9])", text) is not None


def _labels(ids: list[str]) -> list[str]:
    names = {item["id"]: item["label"] for item in LOGIN_PRESETS}
    return [names[preset_id] for preset_id in ids if preset_id in names]


def _template_identity(path: Path) -> tuple[str, str]:
    raw = path.read_bytes()
    head = raw[:800].lower()
    if b"<!doctype" in head or b"<!entity" in head or b"entity" in head[:200]:
        raise ValueError("template")
    root = ElementTree.fromstring(raw)
    name = _clean(_first_text(root, "Name"), 80)
    image = _clean(_first_text(root, "Repository"), 180)
    return name, image


def _first_text(root, tag: str) -> str:
    for node in root.iter(tag):
        if node.text:
            return node.text
    return ""


def _clean(value: str, limit: int) -> str:
    text = "".join(ch for ch in (value or "") if ch.isprintable() and ch not in "\r\n\x00")
    return text.strip()[:limit]
