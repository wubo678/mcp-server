package mcp.remote;

public interface RService {
	public static String PARAM = "p";
	public static String METHOD = "m";
	
	
	/** do service */
	public String doIt(String param, Object... objs) throws Exception;
	/** do put bytes service */
	public String putb(String param, byte[] dat, Object... objs) throws Exception;
	/** do get bytes service */
	public byte[] getb(String param, Object... objs) throws Exception;
}
