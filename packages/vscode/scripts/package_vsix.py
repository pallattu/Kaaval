#!/usr/bin/env python3
"""Package packages/vscode into a standard VSIX archive using stdlib Python only."""
import fnmatch
import json
import pathlib
import zipfile

ROOT = pathlib.Path(__file__).resolve().parent.parent

CONTENT_TYPES_XML = """<?xml version="1.0" encoding="utf-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension=".json" ContentType="application/json" />
  <Default Extension=".js" ContentType="application/javascript" />
  <Default Extension=".md" ContentType="text/markdown" />
  <Default Extension=".png" ContentType="image/png" />
  <Default Extension=".vsixmanifest" ContentType="text/xml" />
  <Override PartName="/extension/LICENSE" ContentType="text/plain" />
</Types>
"""


def build_manifest(pkg: dict) -> str:
    publisher = pkg["publisher"]
    name = pkg["name"]
    version = pkg["version"]
    display = pkg["displayName"]
    desc = pkg["description"]
    engine = pkg["engines"]["vscode"]
    repo = pkg["repository"]["url"]
    categories = ",".join(pkg.get("categories", []))
    keywords = ",".join(pkg.get("keywords", []))
    return f"""<?xml version="1.0" encoding="utf-8"?>
<PackageManifest Version="2.0.0" xmlns="http://schemas.microsoft.com/developer/vsx-schema/2011" xmlns:d="http://schemas.microsoft.com/developer/vsx-schema-design/2011">
  <Metadata>
    <Identity Language="en-US" Id="{name}" Version="{version}" Publisher="{publisher}" />
    <DisplayName>{display}</DisplayName>
    <Description xml:space="preserve">{desc}</Description>
    <Tags>{keywords}</Tags>
    <Categories>{categories}</Categories>
    <GalleryFlags>Public</GalleryFlags>
    <Properties>
      <Property Id="Microsoft.VisualStudio.Code.Engine" Value="{engine}" />
      <Property Id="Microsoft.VisualStudio.Code.ExtensionDependencies" Value="" />
      <Property Id="Microsoft.VisualStudio.Code.ExtensionPack" Value="" />
      <Property Id="Microsoft.VisualStudio.Code.ExtensionKind" Value="workspace" />
      <Property Id="Microsoft.VisualStudio.Services.Links.Source" Value="{repo}" />
      <Property Id="Microsoft.VisualStudio.Services.Links.Repository" Value="{repo}" />
      <Property Id="Microsoft.VisualStudio.Services.Branding.Color" Value="{pkg['galleryBanner']['color']}" />
      <Property Id="Microsoft.VisualStudio.Services.Branding.Theme" Value="{pkg['galleryBanner']['theme']}" />
    </Properties>
    <License>extension/LICENSE</License>
    <Icon>extension/{pkg['icon']}</Icon>
  </Metadata>
  <Installation>
    <InstallationTarget Id="Microsoft.VisualStudio.Code" />
  </Installation>
  <Dependencies />
  <Assets>
    <Asset Type="Microsoft.VisualStudio.Code.Manifest" Path="extension/package.json" Addressable="true" />
    <Asset Type="Microsoft.VisualStudio.Services.Content.Details" Path="extension/README.md" Addressable="true" />
    <Asset Type="Microsoft.VisualStudio.Services.Content.Changelog" Path="extension/CHANGELOG.md" Addressable="true" />
    <Asset Type="Microsoft.VisualStudio.Services.Content.License" Path="extension/LICENSE" Addressable="true" />
    <Asset Type="Microsoft.VisualStudio.Services.Icons.Default" Path="extension/{pkg['icon']}" Addressable="true" />
  </Assets>
</PackageManifest>
"""


def load_ignores() -> list[str]:
    ignore_file = ROOT / ".vscodeignore"
    if not ignore_file.is_file():
        return []
    patterns = []
    for raw in ignore_file.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        patterns.append(line)
    return patterns


def is_ignored(rel: str, patterns: list[str]) -> bool:
    for pat in patterns:
        if pat.endswith("/") and (rel.startswith(pat) or f"/{pat}" in f"/{rel}"):
            return True
        if fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(pathlib.PurePosixPath(rel).name, pat):
            return True
    return False


def main() -> None:
    pkg = json.loads((ROOT / "package.json").read_text(encoding="utf-8"))
    out_path = ROOT / f"{pkg['name']}-{pkg['version']}.vsix"
    patterns = load_ignores()

    with zipfile.ZipFile(out_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", CONTENT_TYPES_XML)
        zf.writestr("extension.vsixmanifest", build_manifest(pkg))
        for file_path in sorted(ROOT.rglob("*")):
            if not file_path.is_file():
                continue
            rel = file_path.relative_to(ROOT).as_posix()
            if rel.endswith(".vsix") or is_ignored(rel, patterns):
                continue
            zf.write(file_path, f"extension/{rel}")

    print(f"Packaged {out_path.name} ({out_path.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
