package mcp.web;

import org.springframework.http.server.reactive.ServletHttpHandlerAdapter;
import org.springframework.web.reactive.function.server.RouterFunction;
import org.springframework.web.reactive.function.server.RouterFunctions;

/**
 * Adapts the MCP router function to a servlet in one Spring bean.
 */
public class McpServlet extends ServletHttpHandlerAdapter {

    /**
     * Wraps the router function with Spring's reactive servlet adapter.
     */
    public McpServlet(RouterFunction<?> routerFunction) {
        super(RouterFunctions.toHttpHandler(routerFunction));
    }
}
