package mcp.server;

import org.json.JSONObject;
/**
 * WebView param like this
 * {sid:'foobar', sessionId:'foobarbar', param:{foo:'fooval', bar:'barval'... } ... }
 * @author bato
 * $Id: IServicePutBytes.java,v 1.1 2012/03/22 02:49:52 zhai Exp $
 */
public interface IServicePutBytes {
	/** do put bytes service */
	public JSONObject putb(JSONObject arg, byte[] dat, Object... objs) throws Exception;
}
