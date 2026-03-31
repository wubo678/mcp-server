package mcp.server;

import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Iterator;
import java.util.Map;
import java.util.Set;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.apache.log4j.Logger;
import org.json.JSONException;
import org.json.JSONObject;

import webview.server.ac.AC;
import webview.server.ac.KY;
import webview.server.ac.PA;
import webview.support.UL;
import mcp.server.ac.MAC;
import mcp.remote.RService;
import mcp.support.McpAUL;
import mcp.support.Auth;

/**
 * to call service
 * WebView param like this
 * {sid:'foobar', sessionId:'foobarbar', param:{foo:'fooval', bar:'barval'... } ... }
 * 
 * @author bato
 * $Id: RServiceImpl.java,v 1.3 2013/02/04 03:08:53 zhai Exp $
 */
public class AuthRServiceImpl implements RService {
	private Logger logger   = Logger.getLogger(this.getClass());

	//public method////////////////////////////////////////////////////////////
	public AuthRServiceImpl() {}

	@SuppressWarnings("null")
    public @Override String doIt(String arg, Object... objs) throws Exception {
		logger.info("Service Begin -----------------------------------------------------------------");
		long l = System.currentTimeMillis();
		Object rtn = null;
		String sid = null;
		try {
			JSONObject json = UL.parseJSON(arg);
			logger.info("PA->" + McpAUL.maskSensitive(json).toString(4));
			auth(json, objs);
			sid = json.optString(PA.SID);
			Object svc = AC.etc.getBean(sid);
			rtn = (svc instanceof IService) ? ((IService)svc).doIt(json, objs) : ((ISService)svc).doIt(json, objs);
			if (rtn == null) rtn = UL.parseJSON("{MMM:'message', MSG:'ok.'}");
		} catch (Exception e) {
			logger.error("error",e);
			SimpleDateFormat format = new SimpleDateFormat("yyyy/MM/dd HH:mm:ss.SSS zzz");
			String errorNo = null;
			String errorMsg = e.getMessage()==null ? "java.lang.NullPointerException" : e.getMessage();
			try {
				errorMsg = checkTokenErrorMsg(errorMsg);
				if(errorMsg.startsWith("java.lang")) { // For oasis security.
					errorNo = "ERR-000";
					errorMsg = "SYSTEM ERROR";
				} else if(errorMsg.matches("^\\{.*\\}$")) {
					JSONObject errorJson = new JSONObject(errorMsg);
					errorNo = errorJson.getString(PA.ERROR_NO);
					errorMsg = errorJson.getString(PA.ERROR);
				} else {
					JSONObject errorJson =  getErrorMsg(errorMsg);
					if(errorJson != null) {
						errorNo = errorJson.getString(PA.ERROR_NO);
						errorMsg = errorJson.getString(PA.ERROR);
					} else {
						errorNo = "ERR-999";
						errorMsg = "UNKNOW ERROR";
					}
				}
				rtn = new JSONObject()
							.put(PA.ERROR_NO, errorNo)
							.put(PA.ERROR, errorMsg)
							.put("systemTime", format.format(new Date()));
			} catch (JSONException ex) {
				logger.error("JSON", ex);
			};
		}
		String r = (rtn instanceof JSONObject) ? ((JSONObject)rtn).toString(2) : rtn.toString();
		debuglog(r);
		logger.info("Service Take -> (" + (System.currentTimeMillis() - l) + "ms)");
		return r;
	}
	
	/** get bytes service */
	public @Override byte[] getb(String arg, Object... objs) throws Exception {
		long l = System.currentTimeMillis();
		try {
			JSONObject json = UL.parseJSON(arg);
			auth(json, objs);
			String sid = json.optString(PA.SID);
			IServiceGetBytes sgb = (IServiceGetBytes)AC.etc.getBean(sid);
			byte[] rBytes = sgb.getb(json, objs);
			logger.info("Service " + sid + " take->(" + (System.currentTimeMillis() - l) + "ms)");
			return rBytes;
		} catch (Exception e) {
			logger.error("error",e);
			String errorMsg = e.getMessage()==null ? "IsNULL" : e.getMessage();
			errorMsg = checkTokenErrorMsg(errorMsg);
			String errorNo = null;
			if(errorMsg.startsWith("java.lang")) { // For oasis security.
				errorNo = "ERR-000";
				errorMsg = "SYSTEM ERROR";
			} else if(errorMsg.matches("^\\{.*\\}$")) {
				JSONObject errorJson = new JSONObject(errorMsg);
				errorNo = errorJson.getString(PA.ERROR_NO);
				errorMsg = errorJson.getString(PA.ERROR);
			} else {
				JSONObject errorJson =  getErrorMsg(errorMsg);
				if(errorJson != null) {
					errorNo = errorJson.getString(PA.ERROR_NO);
					errorMsg = errorJson.getString(PA.ERROR);
				} else {
					errorNo = "ERR-999";
					errorMsg = "UNKNOW ERROR";
				}
			}
			
			return new JSONObject().put(PA.ERROR_NO, errorNo).put(PA.ERROR, errorMsg).toString().getBytes("UTF-8");
		}
	}
	
	/** put bytes service */
	public @Override String putb(String arg, byte[] dat, Object... objs) throws Exception {
		long l = System.currentTimeMillis();
		try {
			JSONObject json = UL.parseJSON(arg);
			auth(json, objs);
			String sid = json.optString(PA.SID);
			IServicePutBytes spb = (IServicePutBytes)AC.etc.getBean(sid);
			String r = spb.putb(json, dat, objs).toString();
			logger.info("Service " + sid + " take->(" + (System.currentTimeMillis() - l) + "ms)");
			return r;
		} catch (Exception e) {
			logger.error("error",e);
			String errorMsg = e.getMessage()==null ? "IsNULL" : e.getMessage();
			errorMsg = checkTokenErrorMsg(errorMsg);
			String errorNo = null;
			if(errorMsg.startsWith("java.lang")) { // For oasis security.
				errorNo = "ERR-000";
				errorMsg = "SYSTEM ERROR";
			} else if(errorMsg.matches("^\\{.*\\}$")) {
				JSONObject errorJson = new JSONObject(errorMsg);
				errorNo = errorJson.getString(PA.ERROR_NO);
				errorMsg = errorJson.getString(PA.ERROR);
			} else {
				JSONObject errorJson =  getErrorMsg(errorMsg);
				if(errorJson != null) {
					errorNo = errorJson.getString(PA.ERROR_NO);
					errorMsg = errorJson.getString(PA.ERROR);
				} else {
					errorNo = "ERR-999";
					errorMsg = "UNKNOW ERROR";
				}
			}
			
			return new JSONObject().put(PA.ERROR_NO, errorNo).put(PA.ERROR, errorMsg).toString();
		}
	}
	

	//helper method////////////////////////////////////////////////////////////
	@SuppressWarnings("unused")
    protected void auth(JSONObject param, Object... objs) throws Exception {
		HttpServletRequest request = (HttpServletRequest) objs[0];
		HttpServletResponse response = (HttpServletResponse) objs[1];
		checkParam(param);
		String sid = param.optString(PA.SID);
		
		if (((Set<?>)(AC.sys.getBean(KY.OPEN_SERVICES))).contains(sid)) {
			//open bean go
		} else {
            Auth auth = (Auth) AC.sys.getBean(McpKY.AUTH);
            auth.requireAccessToken(request, param);
            McpAUL.attachAuthorization(param, request);
		}
	}
	
	protected void checkParam(JSONObject param) throws Exception {
		checkPa(param, PA.SID);
	}
	protected void checkPa(JSONObject param, String key) throws Exception {
		if ( param.optString(key, null) == null ) throw new Exception("param " + key + " is required.");
	}
	protected void debuglog(String log) throws Exception {
		int len =  3000; // we just show < 3000 letter of return
		String masked = McpAUL.maskSensitiveText(log);
		if (masked.length() > len) {
			logger.debug("r->" + masked.substring(0,len));
		} else {
			logger.debug("r->" + masked);
		}
	}
	@SuppressWarnings("unchecked")
	protected JSONObject getErrorMsg(String msg) throws Exception {
		Map<?,?> msgMap = ((Map<?,?>) AC.sys.getBean("msg"));
		JSONObject errorJson = null;
		Iterator<String> iter = (Iterator<String>) msgMap.keySet().iterator();
		while(iter.hasNext()) {
			String key = iter.next();
			String error = MAC.msg(key, msg);
			if(error != null) {
				errorJson = new JSONObject(error);
				break;
			}
		}
		return errorJson;
	}
	
	@SuppressWarnings("unchecked")
	protected String checkTokenErrorMsg(String msg) throws Exception {
		if (msg == null) return null;
		String rawMsg = msg.trim();
		String matchMsg = rawMsg;
		if(rawMsg.matches("^\\{.*\\}$")) {
			try {
				JSONObject json = new JSONObject(rawMsg);
				if(json.has(PA.ERROR_NO) && json.has(PA.ERROR)) {
					return rawMsg;
				}
				if(json.has(PA.ERROR)) {
					matchMsg = json.optString(PA.ERROR, rawMsg);
				}
			} catch (JSONException ignore) {}
		}
		Map<?,?> msgMap = ((Map<?,?>) AC.sys.getBean("msg"));
		Iterator<String> iter = (Iterator<String>) msgMap.keySet().iterator();
		while(iter.hasNext()) {
			String key = iter.next();
			String error = MAC.tokenMsg(key, matchMsg);
			if(error != null) {
				return error;
			}
		}
		return rawMsg;
	}
}

