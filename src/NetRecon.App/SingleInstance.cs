using System.Security.Cryptography;
using System.Text;
using System.Windows;

namespace NetRecon.App;

/// <summary>
/// One running copy per data folder. A second launch signals the first to
/// bring its window forward, then exits. Copies with different data folders
/// (say, two portable copies on different drives) can still run side by side.
/// </summary>
internal sealed class SingleInstance : IDisposable
{
    private readonly Mutex _mutex;
    private readonly EventWaitHandle? _showSignal;
    private readonly RegisteredWaitHandle? _registration;

    private SingleInstance(Mutex mutex, EventWaitHandle? showSignal, RegisteredWaitHandle? registration)
    {
        _mutex = mutex;
        _showSignal = showSignal;
        _registration = registration;
    }

    /// <summary>
    /// Returns the guard when this is the first copy for <paramref name="dataRoot"/>;
    /// otherwise asks the running copy to show itself and returns null.
    /// </summary>
    public static SingleInstance? TryAcquire(string dataRoot, Action showWindow)
    {
        var hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(dataRoot.ToUpperInvariant())))[..16];
        var name = $@"Local\dNetRecon-{hash}";

        var mutex = new Mutex(initiallyOwned: true, name, out var createdNew);
        if (!createdNew)
        {
            mutex.Dispose();
            if (EventWaitHandle.TryOpenExisting(name + "-show", out var existing))
            {
                existing.Set();
                existing.Dispose();
            }
            return null;
        }

        var signal = new EventWaitHandle(false, EventResetMode.AutoReset, name + "-show");
        var registration = ThreadPool.RegisterWaitForSingleObject(signal,
            (_, _) => Application.Current?.Dispatcher.BeginInvoke(showWindow), null, Timeout.Infinite, executeOnlyOnce: false);
        return new SingleInstance(mutex, signal, registration);
    }

    /// <summary>Restores and activates a window, even from behind other apps.</summary>
    public static void BringForward(Window? window)
    {
        if (window is null)
            return;
        if (window.WindowState == WindowState.Minimized)
            window.WindowState = WindowState.Normal;
        window.Show();
        window.Activate();
        window.Topmost = true;   // Windows only lets a background app take focus this way
        window.Topmost = false;
        window.Focus();
    }

    public void Dispose()
    {
        _registration?.Unregister(null);
        _showSignal?.Dispose();
        try
        {
            _mutex.ReleaseMutex();
        }
        catch (ApplicationException)
        {
            // Not owned by this thread any more; disposing still frees it.
        }
        _mutex.Dispose();
    }
}
