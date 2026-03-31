package mcp.server;

import org.json.JSONObject;
/**
 * WebView param like this
 * {sid:'foobar', sessionId:'foobarbar', param:{foo:'fooval', bar:'barval'... } ... }
 * @author bato
 * $Id: IService.java,v 1.1 2012/03/22 02:49:52 zhai Exp $
 */
public interface IService {
	public JSONObject doIt (JSONObject arg, Object... objs) throws Exception ;
}
