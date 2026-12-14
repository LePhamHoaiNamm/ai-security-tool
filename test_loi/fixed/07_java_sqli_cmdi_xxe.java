/**
 * Kịch bản 07 (Java - Fixed):
 * Đã khắc phục Command Injection, SQL Injection, XXE, Weak Hash (MD5) và Weak Cipher (AES/ECB).
 */
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import javax.crypto.Cipher;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;

class FixedOrderService {

    public boolean checkHostReachable(String host) throws Exception {
        if (host == null || !host.matches("^[a-zA-Z0-9.-]{1,64}$")) {
            throw new IllegalArgumentException("Invalid hostname");
        }
        // Đã vá Critical (CMDi): Dùng API Java InetAddress thay vì gọi Runtime.exec()
        return InetAddress.getByName(host).isReachable(2000);
    }

    public ResultSet findOrderByCode(Connection conn, String orderCode) throws Exception {
        // Đã vá Critical (SQLi): Dùng PreparedStatement với placeholder ?
        PreparedStatement ps = conn.prepareStatement("SELECT * FROM orders WHERE code = ?");
        ps.setString(1, orderCode);
        return ps.executeQuery();
    }

    public DocumentBuilderFactory createSecureXmlParser() throws Exception {
        // Đã vá High (XXE): Khóa hoàn toàn DOCTYPE và External Entities theo khuyến nghị OWASP
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
        dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        dbf.setFeature("http://xml.org/sax/features/external-general-entities", false);
        dbf.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
        dbf.setXIncludeAware(false);
        dbf.setExpandEntityReferences(false);
        return dbf;
    }

    public byte[] hashValueStrong(String value) throws Exception {
        // Đã vá Medium (MD5): Nâng cấp lên SHA-256 (mật khẩu nên dùng BCrypt/Argon2)
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        return md.digest(value.getBytes(StandardCharsets.UTF_8));
    }

    public Cipher createStrongCipher() throws Exception {
        // Đã vá High (AES/ECB): Chuyển sang AES/GCM/NoPadding có xác thực toàn vẹn
        return Cipher.getInstance("AES/GCM/NoPadding");
    }
}
