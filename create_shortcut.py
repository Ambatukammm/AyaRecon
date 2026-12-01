#!/usr/bin/env python3
"""
AyaRecon: create one-click shortcuts (Windows).
Made by Ruel.

Puts an "AyaRecon" shortcut with the AyaRecon logo on your Desktop and in the
Start Menu. It opens the app straight away, with no console window. Right-click
either one and choose "Pin to taskbar" or "Pin to Start".

    python create_shortcut.py              # Desktop + Start Menu
    python create_shortcut.py --no-desktop # Start Menu only
    python create_shortcut.py --remove     # delete the shortcuts again

Re-run it if you move the AyaRecon folder or reinstall Python.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
NAME = "AyaRecon"
APP_ID = "Ruel.AyaRecon"          # must match APP_ID in ayarecon/gui/app.py
ICON = HERE / "ayarecon" / "assets" / "ayarecon.ico"
MAIN = HERE / "main.py"

# PowerShell: create the .lnk, then stamp it with the app's AppUserModelID so a
# pinned shortcut and the running window share one taskbar button.
PS_SCRIPT = r'''
param($Lnk, $Target, $Arguments, $WorkDir, $Icon, $AppId, $Desc)
$sh = New-Object -ComObject WScript.Shell
$s = $sh.CreateShortcut($Lnk)
$s.TargetPath = $Target
$s.Arguments = $Arguments
$s.WorkingDirectory = $WorkDir
$s.IconLocation = "$Icon,0"
$s.Description = $Desc
$s.Save()

Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
[StructLayout(LayoutKind.Sequential, Pack = 4)]
public struct PKEY { public Guid fmtid; public uint pid; }
[StructLayout(LayoutKind.Explicit)]
public struct PROPVAR { [FieldOffset(0)] public ushort vt; [FieldOffset(8)] public IntPtr p; }
[ComImport, Guid("886D8EEB-8CF2-4446-8D02-CDBA1DBDCF99"),
 InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
public interface IPropStore {
    int GetCount(out uint c);
    int GetAt(uint i, out PKEY k);
    int GetValue(ref PKEY k, out PROPVAR v);
    int SetValue(ref PKEY k, ref PROPVAR v);
    int Commit();
}
public static class AyaAumid {
    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    static extern int SHGetPropertyStoreFromParsingName(
        string path, IntPtr pbc, int flags, ref Guid riid, out IPropStore ps);
    public static void Set(string lnk, string id) {
        Guid iid = new Guid("886D8EEB-8CF2-4446-8D02-CDBA1DBDCF99");
        IPropStore ps;
        Marshal.ThrowExceptionForHR(SHGetPropertyStoreFromParsingName(lnk, IntPtr.Zero, 2, ref iid, out ps));
        PKEY key = new PKEY();
        key.fmtid = new Guid("9F4C2855-9F79-4B39-A8D0-E1D42DE1D5F3"); key.pid = 5;
        PROPVAR pv = new PROPVAR(); pv.vt = 31; pv.p = Marshal.StringToCoTaskMemUni(id);
        try {
            Marshal.ThrowExceptionForHR(ps.SetValue(ref key, ref pv));
            Marshal.ThrowExceptionForHR(ps.Commit());
        } finally {
            Marshal.FreeCoTaskMem(pv.p);
            Marshal.ReleaseComObject(ps);
        }
    }
}
"@
[AyaAumid]::Set($Lnk, $AppId)
'''


def _pythonw() -> Path:
    """The windowless Python that matches the one running this script."""
    exe = Path(sys.executable)
    for cand in (exe.with_name("pythonw.exe"), exe.parent.parent / "pythonw.exe"):
        if cand.exists():
            return cand
    found = shutil.which("pythonw")
    if found:
        return Path(found)
    return exe                                   # last resort: works, but shows a console


def _folder(kind: str) -> Path:
    """Desktop / Start Menu Programs folder (handles OneDrive-redirected Desktops)."""
    out = subprocess.run(
        ["powershell", "-NoProfile", "-Command",
         f"[Environment]::GetFolderPath('{kind}')"],
        capture_output=True, text=True, check=True)
    return Path(out.stdout.strip())


def _make(lnk: Path, pyw: Path) -> None:
    script = HERE / ".make_shortcut.ps1"
    script.write_text(PS_SCRIPT, encoding="utf-8-sig")
    try:
        subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script),
             "-Lnk", str(lnk), "-Target", str(pyw), "-Arguments", f'"{MAIN}"',
             "-WorkDir", str(HERE), "-Icon", str(ICON), "-AppId", APP_ID,
             "-Desc", "AyaRecon: Security Recon & Defence (made by Ruel)"],
            check=True, capture_output=True, text=True)
    except subprocess.CalledProcessError as exc:
        raise RuntimeError((exc.stderr or exc.stdout or str(exc)).strip()) from None
    finally:
        script.unlink(missing_ok=True)


def main(argv: list[str]) -> int:
    if not sys.platform.startswith("win"):
        print("This makes Windows shortcuts. On Linux/macOS, run:  python3 main.py")
        return 1
    if not ICON.exists():
        print(f"[ERROR] Logo not found at {ICON}")
        return 1

    targets = [_folder("Programs") / f"{NAME}.lnk"]
    if "--no-desktop" not in argv:
        targets.insert(0, _folder("Desktop") / f"{NAME}.lnk")

    if "--remove" in argv:
        for lnk in targets:
            if lnk.exists():
                lnk.unlink()
                print(f"Removed {lnk}")
        return 0

    pyw = _pythonw()
    ok = True
    for lnk in targets:
        try:
            _make(lnk, pyw)
            print(f"Created  {lnk}")
        except Exception as exc:
            ok = False
            print(f"[ERROR] Couldn't create {lnk}:\n  {exc}")
    if ok:
        print("\nDouble-click AyaRecon to start it. To pin it, right-click the shortcut and")
        print('choose "Pin to taskbar" or "Pin to Start".')
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
