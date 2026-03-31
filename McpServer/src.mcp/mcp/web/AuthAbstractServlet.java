package mcp.web;

import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.util.HashMap;
import java.util.Map;

import jakarta.servlet.ServletConfig;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.json.JSONObject;

import webview.server.ac.PA;
import mcp.remote.RService;
import mcp.server.AuthRServiceImpl;

public abstract class AuthAbstractServlet extends HttpServlet {
	private static final long serialVersionUID = 1L;
	private RService client = null;
	private String rpcHost = "localhost";
	private int rpcPort = 5555;
//	private boolean useSsl = false;
	protected String contentType = null;
	private Map<String, String> methodTypeMap = new HashMap<String, String>();
	
	public @Override void init(ServletConfig config) throws ServletException {
		super.init(config);
		String server = getInitParameter("server");
		if(server!=null) {
			String[] serverArr = server.split(":");
			contentType = (String)getInitParameter("contentType");
			setRpcHost(serverArr[0]);
			setRpcPort(Integer.parseInt(serverArr[1]));
		}
	}
	
	public void checkRequestMethodType(HttpServletRequest request, HttpServletResponse response) throws Exception {
		String methodType = request.getMethod();
		String sid = request.getParameter(PA.SID);
		if(methodTypeMap.containsKey(sid)) {
			String type = methodTypeMap.get(sid);
			if(!methodType.equals(type)) {
				request.setCharacterEncoding("UTF-8");
				response.setCharacterEncoding("UTF-8");
				
				String errorMsg = "Request method type[" + methodType + "] is wrong in sid[" + sid + "], please use " + type + " method to request.";
				JSONObject rtnJson = new JSONObject();
				rtnJson.put(PA.ERROR, errorMsg);
				String rtnVal = rtnJson.toString();
				
				PrintWriter writer = new PrintWriter(new OutputStreamWriter(response.getOutputStream(), "UTF-8"));
				writer.write(rtnVal);
				writer.flush();
				writer.close();
				throw new Exception(errorMsg);
			}
		}
	}
	
	/**
	 * Create service
	 * @return
	 * @throws Exception
	 */
	protected RService createService() throws Exception {
		if (client == null) {
			client = new AuthRServiceImpl();
		}
		return client;
	}
	
	public String getRpcHost() {
		return rpcHost;
	}
	public void setRpcHost(String rpcHost) {
		this.rpcHost = rpcHost;
	}
	public int getRpcPort() {
		return rpcPort;
	}
	public void setRpcPort(int rpcPort) {
		this.rpcPort = rpcPort;
	}
	public Map<String, String> getMethodTypeMap() {
		return methodTypeMap;
	}
	public void setMethodTypeMap(Map<String, String> methodTypeMap) {
		this.methodTypeMap = methodTypeMap;
	}
	public String getContentType() {
		return contentType;
	}
	public void setContentType(String contentType) {
		this.contentType = contentType;
	}
}
