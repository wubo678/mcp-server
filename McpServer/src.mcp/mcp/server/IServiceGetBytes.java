package mcp.server;

import org.json.JSONObject;

/**
 * WebView param like this
 * {sid:'foobar', sessionId:'foobarbar', param:{foo:'fooval', bar:'barval'... } ... }
 * @author bato
 * $Id: IServiceGetBytes.java,v 1.1 2012/03/22 02:49:51 zhai Exp $
 */
public interface IServiceGetBytes {
	/** do get bytes service */
	public byte[] getb(JSONObject arg, Object... objs) throws Exception;
}
