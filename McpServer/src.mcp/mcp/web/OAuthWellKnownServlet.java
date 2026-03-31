package mcp.web;

import java.io.IOException;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.net.URI;

import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.apache.log4j.Logger;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import mcp.service.oauth.JwtAccessTokenService;
import webview.server.ac.AC;

/**
 * Serves OAuth well-known discovery metadata for the current MCP resource
 * server and its paired OAuth authorization server.
 */
public class OAuthWellKnownServlet extends HttpServlet {
    private static final long serialVersionUID = 1L;

    private Logger logger = Logger.getLogger(getClass());

    /**
     * Handles GET requests for well-known OAuth discovery documents.
     */
    protected @Override void service(HttpServletRequest request, HttpServletResponse response) throws ServletException, IOException {
        request.setCharacterEncoding("UTF-8");
        response.setCharacterEncoding("UTF-8");
        response.setContentType("application/json");

        if (!"GET".equalsIgnoreCase(request.getMethod())) {
            response.setStatus(HttpServletResponse.SC_METHOD_NOT_ALLOWED);
            writeJson(response, singleError("Method Not Allowed"));
            return;
        }

        try {
            String requestPath = requestPath(request);
            JwtAccessTokenService tokenService = getJwtAccessTokenService();
            String issuer = normalizeBaseUrl(tokenService.getIssuer());
            String resource = normalizeBaseUrl(tokenService.getAudience());

            if (matchesProtectedResourcePath(requestPath, resource)) {
                logger.info("Serving OAuth protected resource metadata path=" + requestPath);
                writeJson(response, protectedResourceMetadata(resource, issuer));
                return;
            }
            if (matchesAuthorizationServerPath(requestPath, issuer)) {
                logger.info("Serving OAuth authorization server metadata path=" + requestPath);
                writeJson(response, authorizationServerMetadata(issuer));
                return;
            }

            response.setStatus(HttpServletResponse.SC_NOT_FOUND);
            writeJson(response, singleError("Not Found"));
        } catch (Exception e) {
            logger.error("Failed to serve OAuth well-known metadata.", e);
            response.setStatus(HttpServletResponse.SC_INTERNAL_SERVER_ERROR);
            writeJson(response, singleError("Internal Server Error"));
        }
    }

    /**
     * Returns the metadata document for the protected MCP resource.
     */
    private JSONObject protectedResourceMetadata(String resource, String issuer) throws Exception {
        return new JSONObject()
                .put("resource", resource)
                .put("authorization_servers", new JSONArray().put(issuer))
                .put("bearer_methods_supported", new JSONArray().put("header"));
    }

    /**
     * Returns the metadata document for the OAuth authorization server.
     */
    private JSONObject authorizationServerMetadata(String issuer) throws Exception {
        return new JSONObject()
                .put("issuer", issuer)
                .put("token_endpoint", issuer + "/token")
                .put("registration_endpoint", issuer + "/register")
                .put("jwks_uri", issuer + "/jwks")
                .put("revocation_endpoint", issuer + "/revoke")
                .put("grant_types_supported", new JSONArray().put("client_credentials").put("refresh_token"))
                .put("token_endpoint_auth_methods_supported", new JSONArray().put("client_secret_basic").put("client_secret_post"));
    }

    /**
     * Matches both the generic and path-qualified resource metadata locations.
     */
    private boolean matchesProtectedResourcePath(String requestPath, String resource) throws Exception {
        String suffix = pathSuffix(resource);
        return "/.well-known/oauth-protected-resource".equals(requestPath)
                || ("/.well-known/oauth-protected-resource" + suffix).equals(requestPath);
    }

    /**
     * Matches both the generic and path-qualified authorization metadata locations.
     */
    private boolean matchesAuthorizationServerPath(String requestPath, String issuer) throws Exception {
        String suffix = pathSuffix(issuer);
        return "/.well-known/oauth-authorization-server".equals(requestPath)
                || ("/.well-known/oauth-authorization-server" + suffix).equals(requestPath);
    }

    /**
     * Extracts the path component from a configured absolute URL.
     */
    private String pathSuffix(String absoluteUrl) throws Exception {
        URI uri = new URI(absoluteUrl);
        String path = uri.getPath();
        if (path == null || path.length() == 0 || "/".equals(path)) {
            return "";
        }
        return path.endsWith("/") ? path.substring(0, path.length() - 1) : path;
    }

    /**
     * Normalizes configured URLs so generated endpoint paths do not double the slash.
     */
    private String normalizeBaseUrl(String url) {
        if (url == null) {
            return "";
        }
        String trimmed = url.trim();
        if (trimmed.endsWith("/")) {
            return trimmed.substring(0, trimmed.length() - 1);
        }
        return trimmed;
    }

    /**
     * Returns the current request URI path within the root context.
     */
    private String requestPath(HttpServletRequest request) {
        String contextPath = request.getContextPath();
        String requestUri = request.getRequestURI();
        if (contextPath != null && contextPath.length() > 0 && requestUri.startsWith(contextPath)) {
            requestUri = requestUri.substring(contextPath.length());
        }
        if (requestUri == null || requestUri.length() == 0) {
            return "/";
        }
        if (requestUri.length() > 1 && requestUri.endsWith("/")) {
            return requestUri.substring(0, requestUri.length() - 1);
        }
        return requestUri;
    }

    /**
     * Loads the configured JWT token service from the Spring container.
     */
    private JwtAccessTokenService getJwtAccessTokenService() {
        return (JwtAccessTokenService) AC.etc.getBean("oauth-jwt-access-token-service");
    }

    /**
     * Writes a JSON document to the response using UTF-8.
     */
    private void writeJson(HttpServletResponse response, JSONObject json) throws IOException {
        PrintWriter writer = new PrintWriter(new OutputStreamWriter(response.getOutputStream(), "UTF-8"));
        try {
            writer.write(json.toString(2));
        } catch (JSONException e) {
            writer.write("{\"error\":\"Internal Server Error\"}");
        }
        writer.flush();
        writer.close();
    }

    /**
     * Builds a one-field error payload for lightweight metadata failures.
     */
    private JSONObject singleError(String message) {
        try {
            return new JSONObject().put("error", message);
        } catch (JSONException e) {
            return new JSONObject();
        }
    }
}
