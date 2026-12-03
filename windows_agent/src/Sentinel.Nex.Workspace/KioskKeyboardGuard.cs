using System.Diagnostics;
using System.Runtime.InteropServices;

namespace Sentinel.Nex.Workspace;

/// <summary>
/// Low-level Win32 keyboard guard (WH_KEYBOARD_LL) used in tandem with OS-level
/// Explorer NoWinKeys, DisableTaskMgr, Winlogon Shell / Shell Launcher policies
/// to block Win, Win+Tab, Alt+Tab, Alt+F4, Ctrl+Esc, and Ctrl+Shift+Esc escapes.
/// </summary>
internal sealed class KioskKeyboardGuard : IDisposable
{
    private const int WH_KEYBOARD_LL = 13;
    private const int WM_KEYDOWN = 0x0100;
    private const int WM_SYSKEYDOWN = 0x0104;

    private const int VK_TAB = 0x09;
    private const int VK_ESCAPE = 0x1B;
    private const int VK_F4 = 0x73;
    private const int VK_LWIN = 0x5B;
    private const int VK_RWIN = 0x5C;
    private const int VK_CONTROL = 0x11;
    private const int VK_SHIFT = 0x10;
    private const int VK_MENU = 0x12;

    private delegate IntPtr LowLevelKeyboardProc(int nCode, IntPtr wParam, IntPtr lParam);

    private readonly LowLevelKeyboardProc _proc;
    private IntPtr _hookId = IntPtr.Zero;
    private bool _enabled;

    public KioskKeyboardGuard()
    {
        _proc = HookCallback;
    }

    public void Enable()
    {
        if (_enabled && _hookId != IntPtr.Zero) return;
        using var curProcess = Process.GetCurrentProcess();
        using var curModule = curProcess.MainModule;
        var modHandle = curModule != null ? GetModuleHandle(curModule.ModuleName) : IntPtr.Zero;
        _hookId = SetWindowsHookEx(WH_KEYBOARD_LL, _proc, modHandle, 0);
        _enabled = _hookId != IntPtr.Zero;
    }

    public void Disable()
    {
        _enabled = false;
        if (_hookId != IntPtr.Zero)
        {
            UnhookWindowsHookEx(_hookId);
            _hookId = IntPtr.Zero;
        }
    }

    public static bool ShouldBlockKey(int vkCode, bool altDown, bool ctrlDown, bool shiftDown, bool winDown)
    {
        if (vkCode == VK_LWIN || vkCode == VK_RWIN) return true;
        if (winDown) return true; // Win+Tab, Win+R, Win+E, Win+X, etc.
        if (altDown && (vkCode == VK_TAB || vkCode == VK_ESCAPE || vkCode == VK_F4)) return true;
        if (ctrlDown && vkCode == VK_ESCAPE) return true;
        if (ctrlDown && shiftDown && vkCode == VK_ESCAPE) return true;
        return false;
    }

    private IntPtr HookCallback(int nCode, IntPtr wParam, IntPtr lParam)
    {
        if (_enabled && nCode >= 0 && (wParam == (IntPtr)WM_KEYDOWN || wParam == (IntPtr)WM_SYSKEYDOWN))
        {
            int vkCode = Marshal.ReadInt32(lParam);
            bool altDown = (GetAsyncKeyState(VK_MENU) & 0x8000) != 0;
            bool ctrlDown = (GetAsyncKeyState(VK_CONTROL) & 0x8000) != 0;
            bool shiftDown = (GetAsyncKeyState(VK_SHIFT) & 0x8000) != 0;
            bool winDown = (GetAsyncKeyState(VK_LWIN) & 0x8000) != 0 || (GetAsyncKeyState(VK_RWIN) & 0x8000) != 0;

            if (ShouldBlockKey(vkCode, altDown, ctrlDown, shiftDown, winDown))
            {
                return (IntPtr)1;
            }
        }
        return CallNextHookEx(_hookId, nCode, wParam, lParam);
    }

    public void Dispose() => Disable();

    [DllImport("user32.dll", CharSet = CharSet.Auto, SetLastError = true)]
    private static extern IntPtr SetWindowsHookEx(int idHook, LowLevelKeyboardProc lpfn, IntPtr hMod, uint dwThreadId);

    [DllImport("user32.dll", CharSet = CharSet.Auto, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool UnhookWindowsHookEx(IntPtr hhk);

    [DllImport("user32.dll", CharSet = CharSet.Auto, SetLastError = true)]
    private static extern IntPtr CallNextHookEx(IntPtr hhk, int nCode, IntPtr wParam, IntPtr lParam);

    [DllImport("kernel32.dll", CharSet = CharSet.Auto, SetLastError = true)]
    private static extern IntPtr GetModuleHandle(string? lpModuleName);

    [DllImport("user32.dll")]
    private static extern short GetAsyncKeyState(int vKey);
}
