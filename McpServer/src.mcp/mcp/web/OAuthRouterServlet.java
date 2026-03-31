package mcp.web;

import java.io.IOException;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.util.LinkedHashMap;
import java.util.Map;

import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.apache.log4j.Logger;
import org.json.JSONException;
import org.json.JSONObject;

import mcp.remote.RService;
import mcp.server.ac.MAC;
import mcp.support.McpAUL;
import webview.server.ac.PA;

/**
 * Adapts REST-like OAuth endpoints to the existing sid-based dispatcher.
 * The servlet keeps the legacy /oauth/ + sid flow intact while exposing
 * standard-looking endpoints such as /oauth/token and /oauth/jwks.
 */
public class OAuthRouterServlet extends AuthParamDispatcher {
    private static final long serialVersionUID = 1L;

    private Logger logger = Logger.getLogger(getClass());
    private Map<String, Map<String, String>> routeMap = new LinkedHashMap<String, Map<String, String>>();

    /**
     * Routes a standard OAuth endpoint request to the existing sid service chain.
     */
    protected @Override void service(HttpServletRequest request, HttpServletResponse response) throws ServletException, IOException {
        logger.info("--------------------------------------------------------------------------------");
        long startedAt = System.currentTimeMillis();
        PrintWriter writer = null;
        try {
            request.setCharacterEncoding("UTF-8");
            response.setCharacterEncoding("UTF-8");
            response.setContentType("application/json");

            String endpointPath = normalizePath(request);
            String sid = resolveSid(request.getMethod(), endpointPath);

            JSONObject routeParam = new JSONObject();
            dealParam(routeParam, request);
            JSONObject payload = new JSONObject();
            payload.put(PA.SID, sid);
            payload.put(PA.PARAM, unwrapRouteParam(routeParam));

            logger.info("OAuth route path=" + endpointPath + " method=" + request.getMethod() + " sid=" + sid);
            logger.info(McpAUL.maskSensitive(payload));

            RService service = super.createService();
            String result = service.doIt(payload.toString(), request, response);
            if (result == null) {
                throw new Exception(MAC.msg("ERR-017"));
            }

            writer = new PrintWriter(new OutputStreamWriter(response.getOutputStream(), getEncode()));
            writer.write(result);
            writer.flush();
            writer.close();
            writer = null;

            String maskedResult = result.length() < 1000 ? result : result + "\n";
            logger.info("oauth route: (" + (System.currentTimeMillis() - startedAt) + "ms)\n"
                    + McpAUL.maskSensitiveText(maskedResult));
        } catch (RouteException e) {
            logger.warn("Rejected OAuth route request status=" + e.getStatus() + " message=" + e.getMessage());
            response.setStatus(e.getStatus());
            writer = writeError(response, writer, routeErrorJson(e));
        } catch (Exception e) {
            logger.error("Failed to process OAuth route request.", e);
            writer = writeError(response, writer, normalizeError(e));
        }
    }

    /**
     * Resolves the incoming endpoint and method pair to an existing sid.
     */
    private String resolveSid(String method, String path) throws Exception {
        Map<String, String> route = routeMap.get(path);
        if (route == null) {
            throw new RouteException(HttpServletResponse.SC_NOT_FOUND, "Unknown OAuth endpoint.");
        }
        String sid = route.get("sid");
        String expectedMethod = route.get("method");
        if (sid == null || sid.trim().length() == 0) {
            throw new RouteException(HttpServletResponse.SC_INTERNAL_SERVER_ERROR,
                    "No sid is configured for endpoint[" + path + "].");
        }
        return requireMethod(path, method, expectedMethod, sid);
    }

    /**
     * Ensures an endpoint is called with the expected HTTP method.
     */
    private String requireMethod(String path, String actualMethod, String expectedMethod, String sid) throws Exception {
        if (expectedMethod == null || expectedMethod.trim().length() == 0) {
            throw new RouteException(HttpServletResponse.SC_INTERNAL_SERVER_ERROR,
                    "No request method is configured for sid[" + sid + "].");
        }
        if (expectedMethod.equalsIgnoreCase(actualMethod)) {
            return sid;
        }
        throw new RouteException(HttpServletResponse.SC_METHOD_NOT_ALLOWED,
                "Request method type[" + actualMethod + "] is wrong in endpoint[" + path + "], please use " + expectedMethod + " method to request.");
    }

    /**
     * Extracts the request path inside the /oauth context and removes a trailing slash.
     */
    private String normalizePath(HttpServletRequest request) {
        String path = request.getServletPath();
        if (request.getPathInfo() != null && request.getPathInfo().length() > 0) {
            path = (path == null ? "" : path) + request.getPathInfo();
        }
        if (path == null || path.trim().length() == 0) {
            return "/";
        }
        if (path.length() > 1 && path.endsWith("/")) {
            return path.substring(0, path.length() - 1);
        }
        return path;
    }

    /**
     * Accepts both a flat JSON body and a legacy nested {param:{...}} wrapper.
     */
    private JSONObject unwrapRouteParam(JSONObject routeParam) {
        JSONObject param = routeParam;
        if (routeParam.has(PA.PARAM) && routeParam.opt(PA.PARAM) instanceof JSONObject) {
            param = routeParam.getJSONObject(PA.PARAM);
        }
        param.remove(PA.SID);
        return param;
    }

    /**
     * Converts a router-level validation message to a small JSON error payload.
     */
    private String routeErrorJson(RouteException e) {
        String errorMessage = e == null ? null : e.getMessage();
        String errorNo = e != null && e.getStatus() == HttpServletResponse.SC_NOT_FOUND ? "ERR-404" : "ERR-405";
        try {
            return new JSONObject()
                    .put(PA.ERROR_NO, errorNo)
                    .put(PA.ERROR, errorMessage == null ? "Unknown OAuth endpoint." : errorMessage)
                    .toString();
        } catch (JSONException jsonException) {
            return "{\"" + PA.ERROR_NO + "\":\"" + errorNo + "\",\"" + PA.ERROR + "\":\"Unknown OAuth endpoint.\"}";
        }
    }

    /**
     * Reuses the dispatcher error shape for unexpected adapter failures.
     */
    private String normalizeError(Exception e) {
        String errorMessage = e == null ? null : e.getMessage();
        if (errorMessage != null && errorMessage.matches("^\\{.*\\}$")) {
            return errorMessage;
        }
        try {
            return new JSONObject()
                    .put(PA.ERROR_NO, "ERR-999")
                    .put(PA.ERROR, "UNKNOW ERROR")
                    .toString();
        } catch (JSONException jsonException) {
            return "{\"" + PA.ERROR_NO + "\":\"ERR-999\",\"" + PA.ERROR + "\":\"UNKNOW ERROR\"}";
        }
    }

    /**
     * Writes a JSON error response using the dispatcher encoding.
     */
    private PrintWriter writeError(HttpServletResponse response, PrintWriter writer, String json) throws IOException {
        if (writer == null) {
            writer = new PrintWriter(new OutputStreamWriter(response.getOutputStream(), getEncode()));
        }
        writer.write(json);
        writer.flush();
        writer.close();
        return null;
    }

    /**
     * Represents a routing-level HTTP error before the request reaches a sid service.
     */
    private static class RouteException extends Exception {
        private static final long serialVersionUID = 1L;

        private final int status;

        RouteException(int status, String message) {
            super(message);
            this.status = status;
        }

        int getStatus() {
            return status;
        }
    }

    /**
     * Returns the configured OAuth route map.
     */
    public Map<String, Map<String, String>> getRouteMap() {
        return routeMap;
    }

    /**
     * Sets the configured OAuth route map.
     */
    public void setRouteMap(Map<String, Map<String, String>> routeMap) {
        this.routeMap = routeMap == null ? new LinkedHashMap<String, Map<String, String>>() : routeMap;
    }
}
