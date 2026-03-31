package mcpsample;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import org.apache.log4j.Logger;

import io.modelcontextprotocol.server.McpServerFeatures;
import io.modelcontextprotocol.spec.McpSchema.CallToolResult;
import io.modelcontextprotocol.spec.McpSchema.JsonSchema;
import io.modelcontextprotocol.spec.McpSchema.TextContent;
import io.modelcontextprotocol.spec.McpSchema.Tool;
import mcp.utils.MathUtils;
import tools.jackson.databind.ObjectMapper;

public final class McpToolSupport {
    private final Logger logger = Logger.getLogger(this.getClass());

    public List<McpServerFeatures.SyncToolSpecification> createToolSpecifications() throws Exception {
        List<Operation> operations = List.of(
                new Operation("add", "+", "Add", "Add two numbers",
                        "First number", "Second number", "5 + 3 = 8"),
                new Operation("subtract", "-", "Subtract", "Subtract two numbers",
                        "Minuend", "Subtrahend", "5 - 3 = 2"),
                new Operation("multiply", "*", "Multiply", "Multiply two numbers",
                        "First factor", "Second factor", "5 * 3 = 15"),
                new Operation("divide", "/", "Divide", "Divide two numbers (b must not be 0)",
                        "Dividend", "Divisor", "6 / 2 = 3")
        );

        List<McpServerFeatures.SyncToolSpecification> toolSpecifications = new ArrayList<>();
        for (Operation op : operations) {
            ObjectMapper mapper = new ObjectMapper();
            String schemaJson = """
                    {
                      "type": "object",
                      "properties": {
                        "a": {
                          "type": "number",
                          "description": "%s"
                        },
                        "b": {
                          "type": "number",
                          "description": "%s"
                        }
                      },
                      "required": ["a", "b"],
                      "additionalProperties": false
                    }
                    """.formatted(op.aDescription(), op.bDescription());
            JsonSchema inputSchema = mapper.readValue(schemaJson, JsonSchema.class);

            var toolSpec = new McpServerFeatures.SyncToolSpecification(
                    Tool.builder()
                            .name(op.name())
                            .title(op.symbol() + " " + op.title())
                            .description(op.description() + (op.example() != null ? " (e.g. " + op.example() + ")" : ""))
                            .inputSchema(inputSchema)
                            .build(),
                    null,
                    (exchange, request) -> {
                        Map<String, Object> reqArgs = request.arguments();
                        double a = ((Number) reqArgs.get("a")).doubleValue();
                        double b = ((Number) reqArgs.get("b")).doubleValue();

                        double result;
                        switch (op.name()) {
                            case "add" -> result = MathUtils.add(a, b);
                            case "subtract" -> result = MathUtils.subtract(a, b);
                            case "multiply" -> result = MathUtils.multiply(a, b);
                            case "divide" -> result = MathUtils.divide(a, b);
                            default -> throw new IllegalStateException("Unsupported operation: " + op.name());
                        }

                        logger.info(result);
                        return new CallToolResult(List.of(new TextContent(String.valueOf(result))), false, null, null);
                    }
            );
            toolSpecifications.add(toolSpec);
        }
        return toolSpecifications;
    }
}
