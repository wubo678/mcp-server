package mcp.server.vo;

import org.springframework.security.crypto.password.PasswordEncoder;

/**
 * Login User Data Object
 * @author bato
 * $Id: LoginUser.java,v 1.1 2012/03/22 02:50:14 zhai Exp $
 */
public class McpClient implements java.io.Serializable {

	// Fields
	private static final long serialVersionUID = 1L;
	private Integer clientDBId = null;
    private String clientId = null;
    private String clientSecret = null;
    private String clientName = null;
    private String grantType = null;
	private String scope = null;
	private Integer status = null;
	private String redirectUri = null;
	private String accessToken = null;
	private String refreshToken = null;
	private PasswordEncoder passwordEncoder = null;

	// Constructors

	/** default constructor */
	public McpClient() {
	}

    public McpClient(
        Integer clientDBId, String clientName, String clientId, String clientSecret, String grantType,
        String scope, Integer status, String redirectUri, String accessToken, String refreshToken
    ) {
        this.clientDBId = clientDBId;
        this.clientName = clientName;
        this.clientId = clientId;
        this.clientSecret = clientSecret;
        this.grantType = grantType;
        this.scope = scope;
        this.status = status;
        this.redirectUri = redirectUri;
        this.accessToken = accessToken;
        this.refreshToken = refreshToken;
    }

    public Integer getClientDBId() {
        return this.clientDBId;
    }

    public void setClientDBId(Integer clientDBId) {
        this.clientDBId = clientDBId;
    }

    public String getClientId() {
        return this.clientId;
    }

    public void setClientId(String clientId) {
        this.clientId = clientId;
    }

    public String getClientSecret() {
        return this.clientSecret;
    }

    public void setClientSecret(String clientSecret) {
        this.clientSecret = clientSecret;
    }

    public String getClientName() {
        return this.clientName;
    }

    public void setClientName(String clientName) {
        this.clientName = clientName;
    }

    public String getGrantType() {
        return this.grantType;
    }

    public void setGrantType(String grantType) {
        this.grantType = grantType;
    }

    public String getScope() {
        return this.scope;
    }

    public void setScope(String scope) {
        this.scope = scope;
    }

    public Integer getStatus() {
        return this.status;
    }

    public void setStatus(Integer status) {
        this.status = status;
    }

    public String getRedirectUri() {
        return this.redirectUri;
    }

    public void setRedirectUri(String redirectUri) {
        this.redirectUri = redirectUri;
    }

    public String getAccessToken() {
        return this.accessToken;
    }

    public void setAccessToken(String accessToken) {
        this.accessToken = accessToken;
    }

    public String getRefreshToken() {
        return this.refreshToken;
    }

    public void setRefreshToken(String refreshToken) {
        this.refreshToken = refreshToken;
    }

    public PasswordEncoder getPasswordEncoder() {
        return this.passwordEncoder;
    }

    public void setPasswordEncoder(PasswordEncoder passwordEncoder) {
        this.passwordEncoder = passwordEncoder;
    }
}
