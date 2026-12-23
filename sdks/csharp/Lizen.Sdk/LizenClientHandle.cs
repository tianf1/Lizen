using System.Runtime.InteropServices;

namespace Lizen.Sdk;

/// <summary>
/// SafeHandle ownership wrapper for the opaque native <c>LizenClient*</c>.
/// The runtime guarantees <see cref="ReleaseHandle"/> runs exactly once even if
/// a caller forgets to dispose the owning <see cref="LizenClient"/>.
/// </summary>
public sealed class LizenClientHandle : SafeHandle
{
    public LizenClientHandle(IntPtr existingHandle)
        : base(IntPtr.Zero, ownsHandle: true)
    {
        SetHandle(existingHandle);
    }

    public override bool IsInvalid => handle == IntPtr.Zero;

    protected override bool ReleaseHandle()
    {
        NativeMethods.lizen_client_free(handle);
        return true;
    }
}
