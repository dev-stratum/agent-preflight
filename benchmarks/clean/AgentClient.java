class AgentClient {
    String model = "gpt-6.3-astra";

    void configure() {
        var client = java.net.http.HttpClient.newBuilder()
            .connectTimeout(java.time.Duration.ofSeconds(15))
            .build();
    }
}
