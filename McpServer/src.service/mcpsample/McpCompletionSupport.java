package mcpsample;

import java.util.List;

import org.apache.log4j.Logger;

import io.modelcontextprotocol.server.McpServerFeatures;
import io.modelcontextprotocol.spec.McpSchema;
import io.modelcontextprotocol.spec.McpSchema.CompleteResult;

public final class McpCompletionSupport {
    private final Logger logger = Logger.getLogger(this.getClass());

    public List<McpServerFeatures.SyncCompletionSpecification> createCompletionSpecifications() {
        var bookCompletion = new McpServerFeatures.SyncCompletionSpecification(
                new McpSchema.PromptReference("book-expert"),
                (exchange, request) -> new McpSchema.CompleteResult(
                        new CompleteResult.CompleteCompletion(List.of("Agents", "LLM", "RAG"), 3, false)
                )
        );

        var snowCompletion = new McpServerFeatures.SyncCompletionSpecification(
                new McpSchema.PromptReference("snow-analyst"),
                (exchange, request) -> new McpSchema.CompleteResult(
                        new CompleteResult.CompleteCompletion(List.of("North", "West", "Date range"), 3, false)
                )
        );

        logger.info("Completion specifications created: 2");
        return List.of(bookCompletion, snowCompletion);
    }
}
