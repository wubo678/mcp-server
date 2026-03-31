package mcp.server;

import org.json.JSONObject;
/**
 * WebView param like this
 * {sid:'foobar', sessionId:'foobarbar', param:{foo:'fooval', bar:'barval'... } ... }
 * @author bato
 * $Id: ISService.java,v 1.1 2012/03/22 02:49:51 zhai Exp $
 */
public interface ISService {
	public String doIt (JSONObject arg, Object... objs) throws Exception ;
}
