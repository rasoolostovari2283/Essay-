"""
Overleaf / LaTeX Packaging Script for GuardMAS.
Packs all LaTeX source files, sections, figures, and bibtex references into a zip archive
ready to upload directly to Overleaf.com.
"""

import os
import zipfile
import sys

# Ensure UTF-8 output on Windows console
if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass


def create_overleaf_bundle():
    paper_dir = os.path.dirname(os.path.abspath(__file__))
    zip_filename = os.path.join(paper_dir, "GuardMAS_Overleaf_Package.zip")

    files_to_pack = []

    # Main files
    for root, _, files in os.walk(paper_dir):
        for file in files:
            if file.endswith(".tex") or file.endswith(".bib") or file.endswith(".cls"):
                full_path = os.path.join(root, file)
                rel_path = os.path.relpath(full_path, paper_dir)
                files_to_pack.append((full_path, rel_path))

    with zipfile.ZipFile(zip_filename, "w", zipfile.ZIP_DEFLATED) as zipf:
        for full_path, rel_path in files_to_pack:
            zipf.write(full_path, rel_path)
            print(f"  + Added: {rel_path}")

    print(f"\n[OK] Successfully created Overleaf package:")
    print(f"     {zip_filename}")
    print("\nHow to use:")
    print("1. Go to https://www.overleaf.com")
    print("2. Click 'New Project' -> 'Upload Project'")
    print("3. Select this 'GuardMAS_Overleaf_Package.zip' file.")
    print("4. Click Recompile -> Instant IEEE format PDF generated!\n")


if __name__ == "__main__":
    create_overleaf_bundle()
