package webview.http;

import java.net.InetSocketAddress;

import org.eclipse.jetty.server.ConnectionFactory;
import org.eclipse.jetty.server.Connector;
import org.eclipse.jetty.server.HttpConnectionFactory;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.util.thread.ThreadPool;
import org.springframework.beans.factory.InitializingBean;

public class JettyServer extends Server implements InitializingBean {
	public JettyServer(){ super(); }
	public JettyServer(int port){ super(port); }
	public JettyServer(InetSocketAddress addr){ super(addr); }
	public JettyServer(ThreadPool pool){ super(pool); }
	
	@Override
	public void afterPropertiesSet() throws Exception {
		//don't show server info on HTTP header turn it off
		for (Connector y : this.getConnectors()) {
			for (ConnectionFactory x : y.getConnectionFactories()) {
				if (x instanceof HttpConnectionFactory) {
					((HttpConnectionFactory) x).getHttpConfiguration().setSendServerVersion(false);
				}
			}
		}
	}

}
