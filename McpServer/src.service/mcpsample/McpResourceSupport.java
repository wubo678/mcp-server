package mcpsample;

import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import org.apache.log4j.Logger;

import io.modelcontextprotocol.server.McpServerFeatures;
import io.modelcontextprotocol.spec.McpSchema.ReadResourceResult;
import io.modelcontextprotocol.spec.McpSchema.Resource;
import io.modelcontextprotocol.spec.McpSchema.TextResourceContents;

public final class McpResourceSupport {
    private final Logger logger = Logger.getLogger(this.getClass());

    public List<McpServerFeatures.SyncResourceSpecification> createResourceSpecifications() {
        List<Resource> resources = List.of(
                new Resource("custom://proc/book", "Book CSV", "Book CSV metadata",
                        "Read book metadata from CSV", "text/csv", null, null, null),
                new Resource("custom://proc/data", "Snow JSON", "Snow sample dataset",
                        "Read snow sample dataset from JSON", "application/json", null, null, null)
        );

        Map<String, String> fileMap = Map.of(
                "custom://proc/book", "./proc/resource/book.csv",
                "custom://proc/data", "./proc/resource/snow.json"
        );

        List<McpServerFeatures.SyncResourceSpecification> syncResourceSpecifications = new ArrayList<>();
        for (Resource res : resources) {
            var spec = new McpServerFeatures.SyncResourceSpecification(
                    res,
                    (exchange, request) -> {
                        try {
                            String path = fileMap.get(res.uri());
                            String content = Files.readString(Paths.get(path));
                            ReadResourceResult result = new ReadResourceResult(List.of(
                                    new TextResourceContents(res.uri(), content, res.mimeType())
                            ));
                            logger.info(result);
                            return result;
                        } catch (Exception e) {
                            logger.error("Read resource failed", e);
                            return new ReadResourceResult(List.of(
                                    new TextResourceContents(res.uri(), "Error reading file: " + e.getMessage(), "text/plain")
                            ));
                        }
                    }
            );
            syncResourceSpecifications.add(spec);
        }
        return syncResourceSpecifications;
    }
}
