package mcp.server.ac;

import java.util.Map;

import org.json.JSONObject;

import webview.server.ac.AC;
import webview.server.ac.PA;

public class MAC extends AC {
	
	public static String msg(String key) {
		String msg = (String) ((Map<?,?>) AC.sys.getBean("msg")).get(key);
		return "{\""+PA.ERROR_NO+"\":\""+key+"\", \""+PA.ERROR+"\":\"" + msg + "\"}";
	}
	
	public static String msg(String key, String msg) {
		String partialMsg = (String) ((Map<?,?>) AC.sys.getBean("msg")).get(key);
		String rtnMsg = null;
		if(msg.contains(partialMsg)) rtnMsg = "{\""+PA.ERROR_NO+"\":\""+key+"\", \""+PA.ERROR+"\":\"" + msg + "\"}";
		return rtnMsg;
	}
	
	public static String tokenMsg(String key, String msg) {
		String partialMsg = (String) ((Map<?,?>) AC.sys.getBean("msg")).get(key);
		String rtnMsg = null;
		if(msg.contains(partialMsg)) rtnMsg = "{\""+PA.ERROR_NO+"\":\""+key+"\", \""+PA.ERROR+"\":\"" + msg + "\"}";
		return rtnMsg;
	}
	
	public static JSONObject msgJson(String key, String msg) throws Exception {
		String partialMsg = (String) ((Map<?,?>) AC.sys.getBean("msg")).get(key);
		JSONObject json = null;
		if(msg.contains(partialMsg)) {
			json = new JSONObject();
			json.put(PA.ERROR_NO, key);
			json.put(PA.ERROR, msg);
			return json;
		}
		return json;
	}
}
