$ErrorActionPreference = "Stop"

$Root = "D:\PSGR\shivani"
$Backend = "$Root\backend"
$Frontend = "$Root\frontend"
$ReleaseDir = "$Root\release"
$Py = "$Backend\.venv\Scripts\python.exe"
$IconPath = "$Backend\app_icon.ico"

Write-Host "[1/4] Building React production bundle..."
Set-Location $Frontend
npm run build

Write-Host "[2/4] Generating desktop application icon..."
Set-Location $Backend
& $Py -c @"
from PIL import Image, ImageDraw
img = Image.new('RGBA', (256, 256), (6, 9, 19, 255))
d = ImageDraw.Draw(img)
d.rounded_rectangle([12, 12, 244, 244], radius=48, fill=(11, 17, 32, 255), outline=(6, 182, 212, 255), width=8)
pts = [(36, 134), (78, 134), (98, 78), (124, 182), (150, 56), (174, 152), (192, 134), (220, 134)]
d.line(pts, fill=(6, 182, 212, 255), width=14, joint='curve')
d.ellipse([142, 48, 158, 64], fill=(16, 185, 129, 255))
img.save(r'$IconPath', format='ICO', sizes=[(256, 256), (128, 128), (64, 64), (32, 32), (16, 16)])
print('Icon saved:', r'$IconPath')
"@

Write-Host "[3/4] Packaging standalone WearForensicsAI.exe via PyInstaller..."
& $Py -m PyInstaller `
  --noconfirm `
  --clean `
  --onefile `
  --windowed `
  --name "WearForensicsAI" `
  --icon "$IconPath" `
  --add-data "$Frontend\dist;frontend_dist" `
  --collect-all "webview" `
  --collect-submodules "app" `
  --hidden-import "uvicorn.lifespan.on" `
  --hidden-import "uvicorn.protocols.http.auto" `
  --hidden-import "uvicorn.protocols.websockets.auto" `
  --hidden-import "sklearn.utils._typedefs" `
  --hidden-import "sklearn.neighbors._partition_nodes" `
  --hidden-import "sklearn.tree._utils" `
  --hidden-import "scipy._lib.messagestream" `
  --hidden-import "sqlite3" `
  --distpath "$ReleaseDir" `
  --workpath "$Backend\build_tmp" `
  --specpath "$Backend" `
  "$Backend\desktop_app.py"

Write-Host "[4/4] Copying sample datasets & Windows installer helper to release folder..."
New-Item -ItemType Directory -Force -Path "$ReleaseDir\sample_datasets" | Out-Null
Copy-Item "$Root\sample_datasets\*" "$ReleaseDir\sample_datasets\" -Force

Write-Host "Build complete! Executable: $ReleaseDir\WearForensicsAI.exe"
