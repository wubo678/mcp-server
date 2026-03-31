package mcp;

import io.modelcontextprotocol.json.McpJsonMapper;
import io.modelcontextprotocol.json.TypeRef;
import tools.jackson.databind.ObjectMapper;

import java.io.IOException;

import org.apache.log4j.Logger;

public class JacksonMcpMapper implements McpJsonMapper {
	private Logger logger = Logger.getLogger(this.getClass());

    private final ObjectMapper objectMapper = new ObjectMapper();

    @Override
    public <T> T convertValue(Object fromValue, Class<T> type) {
    	logger.info("" + fromValue);
        return objectMapper.convertValue(fromValue, type);
    }

    @Override
    public <T> T convertValue(Object fromValue, TypeRef<T> type) {
        // 将 TypeRef 转换为 Jackson 的 JavaType
        return objectMapper.convertValue(fromValue, objectMapper.getTypeFactory().constructType(type.getType()));
    }

    @Override
    public <T> T readValue(String content, Class<T> type) throws IOException {
        return objectMapper.readValue(content, type);
    }

    @Override
    public <T> T readValue(byte[] content, Class<T> type) throws IOException {
        return objectMapper.readValue(content, type);
    }

    @Override
    public <T> T readValue(String content, TypeRef<T> type) throws IOException {
        return objectMapper.readValue(content, objectMapper.getTypeFactory().constructType(type.getType()));
    }

    @Override
    public <T> T readValue(byte[] content, TypeRef<T> type) throws IOException {
        return objectMapper.readValue(content, objectMapper.getTypeFactory().constructType(type.getType()));
    }

    @Override
    public byte[] writeValueAsBytes(Object value) throws IOException {
        return objectMapper.writeValueAsBytes(value);
    }

    @Override
    public String writeValueAsString(Object value) throws IOException {
        return objectMapper.writeValueAsString(value);
    }
}
