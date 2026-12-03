using NetRecon.Core.Data;

namespace NetRecon.App.Services;

/// <summary>
/// The one SQLite connection, behind the lock that keeps the UI thread and
/// background work from using it at the same time.
/// </summary>
public sealed class DbAccess(Database db)
{
    private readonly object _gate = new();

    /// <summary>The lock itself, for code that holds it across several calls.</summary>
    public object Gate => _gate;

    public T Run<T>(Func<Database, T> work)
    {
        lock (_gate)
            return work(db);
    }

    public void Run(Action<Database> work)
    {
        lock (_gate)
            work(db);
    }
}
