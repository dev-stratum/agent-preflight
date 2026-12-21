public class AgentService
{
    private const string Model = "claude-sonnet-4-5";

    public void Run(string cmd)
    {
        var client = new HttpClient();
        Process.Start(cmd);
    }
}
