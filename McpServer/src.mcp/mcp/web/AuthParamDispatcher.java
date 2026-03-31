package mcp.web;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.net.URLDecoder;
import java.util.Iterator;
import java.util.Map;

import jakarta.servlet.ServletConfig;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.apache.log4j.Logger;
import org.json.JSONArray;
import org.json.JSONObject;

import webview.server.ac.PA;
import webview.support.Base64Deflate;
import webview.support.UL;
import mcp.remote.RService;
import mcp.server.ac.MAC;
import mcp.support.McpAUL;

/**
 * Parameter Dispatcher Servlet
 * Dispatch HTML param to WebView param.
 * WebView param like this
 * {sid:'foobar', sessionId:'foobarbar', param:{foo:'fooval', bar:'barval'... } ... }
 * sid and sessionId is required.
 * 
 * @author bato
 * $Id: ParamDispatcher.java,v 1.2 2013/03/05 06:03:09 zhai Exp $
 */
public class AuthParamDispatcher extends AuthAbstractServlet {
	private static final long serialVersionUID = 1L;
	private Logger logger = Logger.getLogger(getClass());
	private boolean isHtmlPd = false;
	private boolean isBase64 = false;
	private String encode = "UTF-8";
	
	public @Override void init(ServletConfig config) throws ServletException {
		super.init(config);
		String isHtmlPdStr = (String)getInitParameter("isHtmlPd");
		isHtmlPd = isHtmlPdStr==null?false:Boolean.valueOf(isHtmlPdStr);
		String isBase64Str = (String)getInitParameter("isBase64");
		isBase64 = isBase64Str==null?false:Boolean.valueOf(isBase64Str);
	}
	
	protected void service(HttpServletRequest request, HttpServletResponse response) throws ServletException, IOException {
		
		logger.info("--------------------------------------------------------------------------------");
		long l = System.currentTimeMillis();
		PrintWriter writer = null;
		try {
			request.setCharacterEncoding("UTF-8");
			response.setCharacterEncoding("UTF-8");
			
			checkRequestMethodType(request, response);
			
			JSONObject param = new JSONObject();
			
			if (isHtmlPd){
				JSONObject paramData = new JSONObject();
				dealParam(paramData, request);
				param.put(PA.PARAM, paramData);
			}else {
				dealParam(param, request);
			}
			
			String sid = request.getParameter(PA.SID) != null ? request.getParameter(PA.SID) : param.getString(PA.SID);
			if(sid == null || sid.length() < 1 )throw new Exception(MAC.msg("ERR-016"));
			param.put(PA.SID, sid);
			
			logger.info(McpAUL.maskSensitive(param));
			
			RService service = super.createService();
			String rtnVal = service.doIt(param.toString(), request, response);
			
			if(rtnVal==null) throw new Exception(MAC.msg("ERR-017"));
			writer = new PrintWriter(new OutputStreamWriter(response.getOutputStream(), encode));
			writer.write(isBase64?Base64Deflate.getEncodedData(rtnVal):rtnVal);
			writer.flush();
			writer.close();

//			String rtnLog = rtnVal.length()<1000 ? rtnVal:rtnVal.substring(0, 1000) + "\n ...";
			String rtnLog = rtnVal.length()<1000 ? rtnVal:rtnVal + "\n";
			rtnLog = McpAUL.maskSensitiveText(rtnLog);
			logger.info("rservice: (" + (System.currentTimeMillis() - l) + "ms)\n" + rtnLog);
		} catch (Exception e) {
			logger.error("Failed to process OAuth dispatcher request.", e);
			String errorMsg = e.getMessage();
			if(!errorMsg.matches("^\\{.*\\}$")) {
				errorMsg = "{\""+PA.ERROR_NO+"\":\"ERR-999\", \""+PA.ERROR+"\":\"UNKNOW ERROR\"}";
			}
			
			writer = new PrintWriter(new OutputStreamWriter(response.getOutputStream(), encode));
			writer.write(errorMsg);
			writer.flush();
			writer.close();
			writer = null;
		}
	}

	@SuppressWarnings("unchecked")
	protected void dealParam (JSONObject param, HttpServletRequest request) throws Exception {
		Map<?,?> map = request.getParameterMap();
		logger.info("Request param map -> " + McpAUL.maskSensitiveText(String.valueOf(map)));
		for (Object key : map.keySet()) {
			String[] paramValues = (String[])map.get(key);
			if (paramValues != null ) {
				if (paramValues.length == 1) {
					param.put((String)key, paramValues[0].matches("^\\{.*\\}$")?UL.parseJSON(paramValues[0]):paramValues[0]);
				} else {
					param.put((String)key, paramValues);
				}
			}
		}
		
		String requestContentType = request.getContentType();
		if(requestContentType != null && requestContentType.length() != 0) {
			requestContentType = requestContentType.replace(" ", "");
			if ("POST".equals(request.getMethod()) && ("application/json".equalsIgnoreCase(requestContentType) || "application/json;charset=utf-8".equalsIgnoreCase(requestContentType))) {
				BufferedReader reader = request.getReader();
				String line;
				StringBuilder buffer = new StringBuilder();
				while ((line = reader.readLine()) != null) {
					buffer.append(line);
				}
				String query = buffer.toString();
				logger.info("Request body -> " + McpAUL.maskSensitiveText(query));
				if(query != null && query.length() != 0) {
					if(query.trim().startsWith("[")) {
						param.put("paramArray", new JSONArray(query));
					} else if(query.trim().startsWith("{")) {
						JSONObject json = new JSONObject(query);
						Iterator<String> iter = json.descKeys();
						while(iter.hasNext()) {
							String key = iter.next();
							param.put(key, json.get(key));
						}
					} else {
						String[] pairs = query.split("&");
						for (String pair : pairs) {
							int idx = pair.indexOf("=");
							param.put(URLDecoder.decode(pair.substring(0, idx), "UTF-8"), URLDecoder.decode(pair.substring(idx + 1), "UTF-8"));
						}
					}
				} else {
					throw new Exception(MAC.msg("ERR-014"));
				}
			}
		}
	}

	public String getEncode() {
		return encode;
	}

	public void setEncode(String encode) {
		this.encode = encode;
	}
}
