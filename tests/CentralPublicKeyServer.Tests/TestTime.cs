namespace CentralPublicKeyServer.Tests;

/// <summary>
/// A clock the test moves by hand. The cache's whole behaviour is about ages, and waiting out
/// real minutes to check them is not a test anybody would run.
/// </summary>
internal sealed class TestTime : TimeProvider
{
    private long _ticks = new DateTimeOffset(2026, 1, 1, 12, 0, 0, TimeSpan.Zero).UtcTicks;

    public override DateTimeOffset GetUtcNow() =>
        new(Interlocked.Read(ref _ticks), TimeSpan.Zero);

    public void Advance(TimeSpan by) => Interlocked.Add(ref _ticks, by.Ticks);
}
