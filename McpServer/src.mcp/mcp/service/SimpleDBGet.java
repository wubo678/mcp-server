package mcp.service;

import java.util.List;
import java.util.Map;

import org.apache.log4j.Logger;
import org.json.JSONObject;

import webview.server.ac.PA;
import webview.server.db.DBQuery;
import mcp.server.IService;

public class SimpleDBGet implements IService{
	private Logger logger = Logger.getLogger(this.getClass());
	private DBQuery query = null;
	
	@SuppressWarnings("null")
    public @Override JSONObject doIt(JSONObject arg, Object... objs) throws Exception {
		logger.debug("get->" + (arg == null ? "null param" : arg.optString(PA.SID, "")));
		JSONObject param = arg.getJSONObject(PA.PARAM);
		param.put(PA.SESSION_ID, arg.getString(PA.SESSION_ID));
		
		List<Map<String, Object>> data = query.loadFromDB(param);
		
		JSONObject rjson = new JSONObject().put(PA.PARAM, param);
		if(data != null) {
			rjson.put("data", data);
		}
		
		return rjson;
	}
	
	public DBQuery getQuery() {
		return query;
	}
	public void setQuery(DBQuery query) {
		this.query = query;
	}

}
