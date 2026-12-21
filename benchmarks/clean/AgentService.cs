public class AgentService
{
    private const string Model = "claude-sonnet-5-5";

    public HttpClient CreateClient()
    {
        return new HttpClient { Timeout = TimeSpan.FromSeconds(15) };
    }
}
