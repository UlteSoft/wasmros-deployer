"""Construct offline locks for the integration tests' generated bundles."""
import hashlib
from pathlib import Path
import xml.etree.ElementTree as ET


def write_lock(manifest: Path, files):
    """Lock the named bundle-relative inputs and add the binding to the root."""
    lock = ET.Element("lock", version="1")
    for name in sorted(set(files)):
        content = (manifest.parent / name).read_bytes()
        ET.SubElement(lock, "object", file=name, size=str(len(content)),
                      sha256=hashlib.sha256(content).hexdigest())
    payload = ET.tostring(lock, encoding="utf-8")
    lock_path = manifest.with_suffix(".lock")
    lock_path.write_bytes(payload)
    tree = ET.parse(manifest)
    root = tree.getroot()
    root.insert(0, ET.Element("lockfile", file=lock_path.name,
                              sha256=hashlib.sha256(payload).hexdigest(),
                              size=str(len(payload)), **{"security-generation": "1"}))
    tree.write(manifest, encoding="utf-8", xml_declaration=True)
