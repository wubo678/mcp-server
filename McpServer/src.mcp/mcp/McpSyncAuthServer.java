package mcp;

import java.util.List;

import org.apache.log4j.Logger;

import io.modelcontextprotocol.server.McpServer;
import io.modelcontextprotocol.server.McpServerFeatures;
import io.modelcontextprotocol.server.McpStatelessServerFeatures;
import io.modelcontextprotocol.server.McpStatelessSyncServer;
import io.modelcontextprotocol.server.McpSyncServer;
import io.modelcontextprotocol.server.transport.StdioServerTransportProvider;
import io.modelcontextprotocol.spec.McpSchema.ServerCapabilities;
import io.modelcontextprotocol.spec.McpServerTransportProvider;
import io.modelcontextprotocol.spec.McpStreamableServerTransportProvider;
import io.modelcontextprotocol.spec.McpStatelessServerTransport;

public class McpSyncAuthServer {

    private final Logger logger = Logger.getLogger(this.getClass());
    
    private String serverName = "mcp-server";
    private String serverVersion = "1.0.0";
    
    private Object server;
    private Object transportProvider = null;
    private ServerCapabilities capabilities = null;
    
    private List<?> toolsList = null;
    private List<?> resourcesList = null;
    private List<?> promptsList = null;
    private List<?> completionsList = null;
    

    public Object start() {
        if (transportProvider instanceof StdioServerTransportProvider) {
            StdioServerTransportProvider provider = (StdioServerTransportProvider) transportProvider;
            McpSyncServer mcpServer = McpServer.sync(provider)
                .serverInfo(serverName, serverVersion)
                .capabilities(
                    capabilities == null ?
                    ServerCapabilities.builder()
                        .resources(false, true)
                        .tools(true)
                        .prompts(true)
                        .logging()
                            .completions()
                            .build() :
                    capabilities
                )
                .completions(
                        completionsList == null ?
                        new McpServerFeatures.SyncCompletionSpecification[0] :
                        completionsList.toArray(new McpServerFeatures.SyncCompletionSpecification[0])
                )
                .build();
            if (toolsList != null) for (var spec : toolsList) mcpServer.addTool((McpServerFeatures.SyncToolSpecification) spec);
            if (resourcesList != null) for (var spec : resourcesList) mcpServer.addResource((McpServerFeatures.SyncResourceSpecification) spec);
            if (promptsList != null) for (var spec : promptsList) mcpServer.addPrompt((McpServerFeatures.SyncPromptSpecification) spec);
            server = mcpServer;
        } else if (transportProvider instanceof McpServerTransportProvider) {
            McpServerTransportProvider provider = (McpServerTransportProvider) transportProvider;
            McpSyncServer mcpServer = McpServer.sync(provider)
                .serverInfo(serverName, serverVersion)
                .capabilities(
                    capabilities == null ?
                    ServerCapabilities.builder()
                        .resources(false, true)
                        .tools(true)
                        .prompts(true)
                        .logging()
                            .completions()
                            .build() :
                    capabilities
                )
                .completions(
                        completionsList == null ?
                        new McpServerFeatures.SyncCompletionSpecification[0] :
                        completionsList.toArray(new McpServerFeatures.SyncCompletionSpecification[0])
                )
                .build();
            if (toolsList != null) for (var spec : toolsList) mcpServer.addTool((McpServerFeatures.SyncToolSpecification) spec);
            if (resourcesList != null) for (var spec : resourcesList) mcpServer.addResource((McpServerFeatures.SyncResourceSpecification) spec);
            if (promptsList != null) for (var spec : promptsList) mcpServer.addPrompt((McpServerFeatures.SyncPromptSpecification) spec);
            server = mcpServer;
        } else if (transportProvider instanceof McpStreamableServerTransportProvider) {
            McpStreamableServerTransportProvider provider = (McpStreamableServerTransportProvider) transportProvider;
            McpSyncServer mcpServer = McpServer.sync(provider)
                .serverInfo(serverName, serverVersion)
                .capabilities(
                    capabilities == null ?
                    ServerCapabilities.builder()
                        .resources(false, true)
                        .tools(true)
                        .prompts(true)
                        .logging()
                            .completions()
                            .build() :
                    capabilities
                )
                .completions(
                        completionsList == null ?
                        new McpServerFeatures.SyncCompletionSpecification[0] :
                        completionsList.toArray(new McpServerFeatures.SyncCompletionSpecification[0])
                )
                .build();
            if (toolsList != null) for (var spec : toolsList) mcpServer.addTool((McpServerFeatures.SyncToolSpecification) spec);
            if (resourcesList != null) for (var spec : resourcesList) mcpServer.addResource((McpServerFeatures.SyncResourceSpecification) spec);
            if (promptsList != null) for (var spec : promptsList) mcpServer.addPrompt((McpServerFeatures.SyncPromptSpecification) spec);
            server = mcpServer;
        } else if (transportProvider instanceof McpStatelessServerTransport) {
            McpStatelessServerTransport provider = (McpStatelessServerTransport) transportProvider;
            McpStatelessSyncServer mcpServer = McpServer.sync(provider)
                .serverInfo(serverName, serverVersion)
                .capabilities(
                    capabilities == null ?
                    ServerCapabilities.builder()
                        .resources(false, true)
                        .tools(true)
                        .prompts(true)
                        .logging()
                            .completions()
                            .build() :
                    capabilities
                )
                .build();
            if (toolsList != null) for (var spec : toolsList) mcpServer.addTool(toStatelessToolSpecification(spec));
            if (resourcesList != null) for (var spec : resourcesList) mcpServer.addResource(toStatelessResourceSpecification(spec));
            if (promptsList != null) for (var spec : promptsList) mcpServer.addPrompt(toStatelessPromptSpecification(spec));
            server = mcpServer;
        } else {
            throw new IllegalStateException("Unsupported transportProvider type: "
                    + (transportProvider == null ? "null" : transportProvider.getClass().getName()));
        }
                
        logger.info("Mcp server["+serverName+"] version["+serverVersion+"] start.");
        return server;
    }

    private McpStatelessServerFeatures.SyncToolSpecification toStatelessToolSpecification(Object spec) {
        if (spec == null) {
            throw new IllegalArgumentException("Tool specification must not be null");
        }
        if (spec instanceof McpStatelessServerFeatures.SyncToolSpecification) {
            return (McpStatelessServerFeatures.SyncToolSpecification) spec;
        }
        if (spec instanceof McpServerFeatures.SyncToolSpecification) {
            McpServerFeatures.SyncToolSpecification statefulSpec = (McpServerFeatures.SyncToolSpecification) spec;
            return new McpStatelessServerFeatures.SyncToolSpecification(
                    statefulSpec.tool(),
                    (context, request) -> {
                        if (statefulSpec.callHandler() != null) {
                            return statefulSpec.callHandler().apply(null, request);
                        }
                        throw new IllegalArgumentException("Stateful tool specification has no call handler: "
                                + statefulSpec.tool().name());
                    });
        }
        throw new IllegalArgumentException("Unsupported tool specification type for stateless transport: "
                + spec.getClass().getName());
    }

    private McpStatelessServerFeatures.SyncResourceSpecification toStatelessResourceSpecification(Object spec) {
        if (spec == null) {
            throw new IllegalArgumentException("Resource specification must not be null");
        }
        if (spec instanceof McpStatelessServerFeatures.SyncResourceSpecification) {
            return (McpStatelessServerFeatures.SyncResourceSpecification) spec;
        }
        if (spec instanceof McpServerFeatures.SyncResourceSpecification) {
            McpServerFeatures.SyncResourceSpecification statefulSpec = (McpServerFeatures.SyncResourceSpecification) spec;
            return new McpStatelessServerFeatures.SyncResourceSpecification(
                    statefulSpec.resource(),
                    (context, request) -> {
                        if (statefulSpec.readHandler() != null) {
                            return statefulSpec.readHandler().apply(null, request);
                        }
                        String resourceId = statefulSpec.resource() == null ? "<unknown>" : statefulSpec.resource().uri();
                        throw new IllegalArgumentException("Stateful resource specification has no read handler: "
                                + resourceId);
                    });
        }
        throw new IllegalArgumentException("Unsupported resource specification type for stateless transport: "
                + spec.getClass().getName());
    }

    private McpStatelessServerFeatures.SyncPromptSpecification toStatelessPromptSpecification(Object spec) {
        if (spec == null) {
            throw new IllegalArgumentException("Prompt specification must not be null");
        }
        if (spec instanceof McpStatelessServerFeatures.SyncPromptSpecification) {
            return (McpStatelessServerFeatures.SyncPromptSpecification) spec;
        }
        if (spec instanceof McpServerFeatures.SyncPromptSpecification) {
            McpServerFeatures.SyncPromptSpecification statefulSpec = (McpServerFeatures.SyncPromptSpecification) spec;
            return new McpStatelessServerFeatures.SyncPromptSpecification(
                    statefulSpec.prompt(),
                    (context, request) -> {
                        if (statefulSpec.promptHandler() != null) {
                            return statefulSpec.promptHandler().apply(null, request);
                        }
                        String promptName = statefulSpec.prompt() == null ? "<unknown>" : statefulSpec.prompt().name();
                        throw new IllegalArgumentException("Stateful prompt specification has no prompt handler: "
                                + promptName);
                    });
        }
        throw new IllegalArgumentException("Unsupported prompt specification type for stateless transport: "
                + spec.getClass().getName());
    }

    public String getServerName() {
        return this.serverName;
    }

    public void setServerName(String serverName) {
        this.serverName = serverName;
    }

    public String getServerVersion() {
        return this.serverVersion;
    }

    public void setServerVersion(String serverVersion) {
        this.serverVersion = serverVersion;
    }

    public Object getTransportProvider() {
        return this.transportProvider;
    }

    public void setTransportProvider(Object transportProvider) {
        this.transportProvider = transportProvider;
    }

    public ServerCapabilities getCapabilities() {
        return this.capabilities;
    }

    public void setCapabilities(ServerCapabilities capabilities) {
        this.capabilities = capabilities;
    }

    public List<?> getToolsList() {
        return this.toolsList;
    }

    public void setToolsList(List<?> toolsList) {
        this.toolsList = toolsList;
    }

    public List<?> getResourcesList() {
        return this.resourcesList;
    }

    public void setResourcesList(List<?> resourcesList) {
        this.resourcesList = resourcesList;
    }

    public List<?> getPromptsList() {
        return this.promptsList;
    }

    public void setPromptsList(List<?> promptsList) {
        this.promptsList = promptsList;
    }

    public List<?> getCompletionsList() {
        return this.completionsList;
    }

    public void setCompletionsList(List<?> completionsList) {
        this.completionsList = completionsList;
    }

    public Object getServer() {
        return this.server;
    }
}
