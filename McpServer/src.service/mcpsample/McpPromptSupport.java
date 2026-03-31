package mcpsample;

import java.util.List;

import org.apache.log4j.Logger;

import io.modelcontextprotocol.server.McpServerFeatures;
import io.modelcontextprotocol.spec.McpSchema;
import io.modelcontextprotocol.spec.McpSchema.GetPromptResult;
import io.modelcontextprotocol.spec.McpSchema.Prompt;
import io.modelcontextprotocol.spec.McpSchema.PromptArgument;
import io.modelcontextprotocol.spec.McpSchema.PromptMessage;
import io.modelcontextprotocol.spec.McpSchema.Role;

public final class McpPromptSupport {
    private final Logger logger = Logger.getLogger(this.getClass());

    public List<McpServerFeatures.SyncPromptSpecification> createPromptSpecifications() {
        var bookPromptSpec = new McpServerFeatures.SyncPromptSpecification(
                new Prompt("book-expert", "Book expert assistant", List.of(
                        new PromptArgument("topic", "Topic to explain", false)
                )),
                (exchange, request) -> {
                    String topic = (String) request.arguments().getOrDefault("topic", "AI");
                    String promptText = String.format(
                            "Please answer as a book-data expert. First read custom://proc/book and then explain this topic: %s",
                            topic
                    );

                    var message = new PromptMessage(Role.USER, new McpSchema.TextContent(promptText));
                    logger.info(message);
                    return new GetPromptResult("Book expert prompt", List.of(message));
                }
        );

        var snowPromptSpec = new McpServerFeatures.SyncPromptSpecification(
                new Prompt("snow-analyst", "Snow data analyst", List.of(
                        new PromptArgument("query", "Question about snow data", true)
                )),
                (exchange, request) -> {
                    String query = (String) request.arguments().get("query");
                    String promptText = String.format(
                            "Please analyze the snow dataset. First read custom://proc/data, then answer: %s",
                            query
                    );

                    var message = new PromptMessage(Role.USER, new McpSchema.TextContent(promptText));
                    logger.info(message);
                    return new GetPromptResult("Snow analyst prompt", List.of(message));
                }
        );

        return List.of(bookPromptSpec, snowPromptSpec);
    }
}
