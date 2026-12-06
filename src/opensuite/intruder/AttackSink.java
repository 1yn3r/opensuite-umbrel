package opensuite.intruder;

/**
 * Where an {@link AttackEngine} reports what it does. The results window is
 * one; an attack run for the REST API, with no window, has another that keeps
 * its results to be read.
 */
public interface AttackSink {
    /** The number of requests the attack will make. */
    void setTotal(int total);
    /** One finished request. Safe to call from the attack's threads. */
    void addResult(ResultsWindow.Result r);
    /** The last result has been added, or the attack made none. */
    void finished();
    /** Auto-pause stopped the attack at this request. */
    void autoPaused(int number);
}
