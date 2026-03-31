package halexapi;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.Map;

import org.apache.log4j.Logger;
import org.json.JSONException;
import org.json.JSONObject;

import io.modelcontextprotocol.server.McpServerFeatures;
import io.modelcontextprotocol.spec.McpSchema.CallToolResult;
import io.modelcontextprotocol.spec.McpSchema.JsonSchema;
import io.modelcontextprotocol.spec.McpSchema.TextContent;
import io.modelcontextprotocol.spec.McpSchema.Tool;
import mcp.server.McpSyncSpecification;
import tools.jackson.databind.ObjectMapper;

public class HAWeather implements McpSyncSpecification {
    private Logger logger = Logger.getLogger(this.getClass());

    private String schemaTemplate = """
        {
            "type": "object",
            "properties": {
                "lat": {
                    "type": "number",
                    "description": "%s"
                },
                "lon": {
                    "type": "number",
                    "description": "%s"
                }
            },
            "required": ["lat", "lon"],
            "additionalProperties": false
        }
    """;
    private JSONObject infosJson = null;
    private String url = "https://fspweb03.halex.co.jp/vapp2ensemble/hpd?sid=jpwx2-ensemble-api&rem=all&lat={lat}&lon={lon}&key=almas&lk=2&withFullKey=true";

    @Override
    @SuppressWarnings("unchecked")
    public List<?> createSpecifications() throws Exception {
        if (infosJson == null) {
            throw new IllegalStateException("infosJson is null");
        }

        List<McpServerFeatures.SyncToolSpecification> toolSpecifications = new ArrayList<>();
        ObjectMapper mapper = new ObjectMapper();

        Iterator<String> iter = infosJson.keys();
        while (iter.hasNext()) {
            String toolId = iter.next();
            JSONObject info = infosJson.getJSONObject(toolId);
            String latDescription = info.optString("latDescription", "Latitude");
            String lonDescription = info.optString("lonDescription", "Longitude");
            JsonSchema inputSchema = mapper.readValue(schemaTemplate.formatted(latDescription, lonDescription), JsonSchema.class);
            String example = info.optString("example", null);

            var toolSpec = new McpServerFeatures.SyncToolSpecification(
                    Tool.builder()
                            .name(info.getString("name"))
                            .title(info.getString("title"))
                            .description(info.getString("description") + (example != null && !example.isBlank() ? " (e.g. " + example + ")" : ""))
                            .inputSchema(inputSchema)
                            .build(),
                    null,
                    (exchange, request) -> {
                        try {
                            Map<String, Object> reqArgs = request.arguments();
                            double lat = ((Number) reqArgs.get("lat")).doubleValue();
                            double lon = ((Number) reqArgs.get("lon")).doubleValue();

                            HttpClient httpClient = HttpClient.newBuilder()
                                                                .connectTimeout(Duration.ofSeconds(10))
                                                                .build();
                            
                            String requestUrl = url
                                    .replace("{lat}", String.valueOf(lat))
                                    .replace("{lon}", String.valueOf(lon));

                            HttpRequest httpRequest = HttpRequest.newBuilder(URI.create(requestUrl))
                                    .timeout(Duration.ofSeconds(10))
                                    .header("Accept", "application/json")
                                    .GET()
                                    .build();
                            HttpResponse<String> httpResponse = httpClient.send(httpRequest, HttpResponse.BodyHandlers.ofString());

                            if (httpResponse.statusCode() < 200 || httpResponse.statusCode() >= 300) {
                                String error = "HAWeather API returned HTTP " + httpResponse.statusCode() + ": " + httpResponse.body();
                                logger.error(error);
                                return new CallToolResult(List.of(new TextContent(error)), true, null, null);
                            }

                            String resultJson = httpResponse.body();
                            logger.info(resultJson);
                            return new CallToolResult(List.of(new TextContent(resultJson)), false, null, null);
                        } catch (Exception ex) {
                            String error = "HAWeather API call failed: " + ex.getMessage();
                            logger.error(error, ex);
                            return new CallToolResult(List.of(new TextContent(error)), true, null, null);
                        }
                    }
            );
            toolSpecifications.add(toolSpec);
        }

        return toolSpecifications;
    }

    public JSONObject getInfosJson() {
        return this.infosJson;
    }

    public void setInfosJson(String infosJson) {
        try {
            this.infosJson = new JSONObject(infosJson);
        } catch (JSONException e) {
            logger.error("", e);
        }
    }

    public String getUrl() {
        return this.url;
    }

    public void setUrl(String url) {
        this.url = url;
    }

    public String getSchemaTemplate() {
        return this.schemaTemplate;
    }

    public void setSchemaTemplate(String schemaTemplate) {
        this.schemaTemplate = schemaTemplate;
    }
}
