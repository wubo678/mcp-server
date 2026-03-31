package webview.http.handler;

import java.util.Map;

import org.eclipse.jetty.servlet.ServletHolder;
import org.eclipse.jetty.servlet.ServletMapping;

import jakarta.servlet.Servlet;

/**
 * ServletHandler Extension
 * add a map to mapping path string and servlet
 * @author bato
 *
 */
public class ServletHandlerEx extends org.eclipse.jetty.servlet.ServletHandler {
	
	private Map<String, Servlet> pathWithServlets;

	public Map<String, Servlet> getPathWithServlets() {
		return pathWithServlets;
	}

	public void setPathWithServlets(Map<String, Servlet> pathWithServlets) {
		this.pathWithServlets = pathWithServlets;
		int size = this.pathWithServlets.size();
		
		ServletHolder[] holders = new ServletHolder[size];
		ServletMapping[] mappings = new ServletMapping[size];
		int i = 0;
		for (Map.Entry<String, Servlet> pathServlet : this.pathWithServlets.entrySet()) {
			String name = ""+i;
			holders[i] = new ServletHolder(name, pathServlet.getValue());
			ServletMapping mapping  = new ServletMapping();
			mapping.setPathSpec(pathServlet.getKey());
			mapping.setServletName(name);
			mappings[i] = mapping;
			i++;
		}
		
		super.setServlets(holders);
		super.setServletMappings(mappings);
		
	}

}
