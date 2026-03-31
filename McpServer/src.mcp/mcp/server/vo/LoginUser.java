package mcp.server.vo;

import org.springframework.security.crypto.password.PasswordEncoder;

/**
 * Login User Data Object
 * @author bato
 * $Id: LoginUser.java,v 1.1 2012/03/22 02:50:14 zhai Exp $
 */
public class LoginUser implements java.io.Serializable {

	// Fields
	private static final long serialVersionUID = 1L;
	private Integer memberNum;
	private String email;
	private String passwd;
	private String name;
	private String status;
	private Boolean delFlg;
	private String payInfo;
	private String premium;
	private PasswordEncoder passwordEncoder = null;

	// Constructors

	/** default constructor */
	public LoginUser() {
	}

	/** full constructor */
	public LoginUser(Integer memberNum, String email, String passwd, String name,
			String status, Boolean delFlg, String payInfo, String premium) {
		this.memberNum = memberNum;
		this.email = email;
		this.passwd = passwd;
		this.name = name;
		this.status = status;
		this.delFlg = delFlg;
		this.payInfo = payInfo;
		this.premium = premium;
	}
	
	public void encodePass() {
		passwd = passwordEncoder.encode(passwd);
	}

	// Property accessors
	public PasswordEncoder getPasswordEncoder() {
		return passwordEncoder;
	}

	public void setPasswordEncoder(PasswordEncoder passwordEncoder) {
		this.passwordEncoder = passwordEncoder;
	}

	public Integer getMemberNum() {
		return memberNum;
	}

	public void setMemberNum(Integer memberNum) {
		this.memberNum = memberNum;
	}

	public String getEmail() {
		return email;
	}

	public void setEmail(String email) {
		this.email = email;
	}

	public String getPasswd() {
		return passwd;
	}

	public void setPasswd(String passwd) {
		this.passwd = passwd;
	}

	public String getName() {
		return name;
	}

	public void setName(String name) {
		this.name = name;
	}

	public String getStatus() {
		return status;
	}

	public void setStatus(String status) {
		this.status = status;
	}

	public boolean isDelFlg() {
		return delFlg;
	}

	public void setDelFlg(Boolean delFlg) {
		this.delFlg = delFlg;
	}

	public String getPayInfo() {
		return payInfo;
	}

	public void setPayInfo(String payInfo) {
		this.payInfo = payInfo;
	}

	public String getPremium() {
		return premium;
	}

	public void setPremium(String premium) {
		this.premium = premium;
	}
}
