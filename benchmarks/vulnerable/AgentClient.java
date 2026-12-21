class AgentClient {
    String model = "gpt-4o";

    void run(String cmd) throws Exception {
        var client = java.net.http.HttpClient.newHttpClient();
        Runtime.getRuntime().exec(cmd);
    }
}
