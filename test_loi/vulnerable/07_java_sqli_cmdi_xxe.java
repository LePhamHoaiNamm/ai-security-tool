/**
 * Kịch bản 07 (Java - Vulnerable):
 * Command Injection (Runtime.exec) + SQL Injection (executeQuery concat)
 * + XXE (DocumentBuilderFactory) + Weak Hash (MD5) + Weak Cipher (AES/ECB)
 * Mức độ dự kiến: Critical (CMDi, SQLi), High (XXE, AES/ECB), Medium (MD5)
 */
import java.io.IOException;
import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;
import javax.crypto.Cipher;
import javax.xml.parsers.DocumentBuilderFactory;

class VulnerableOrderService {

    public Process runSystemTool(String userArg) throws IOException {
        // Lỗ hổng Critical (A03:2021): Thực thi lệnh hệ điều hành với tham số không kiểm soát
        return Runtime.getRuntime().exec("cmd /c echo " + userArg);
    }

    public ResultSet findOrderByCode(Connection conn, String orderCode) throws Exception {
        Statement stmt = conn.createStatement();
        // Lỗ hổng Critical (A03:2021): Nối chuỗi trực tiếp vào executeQuery()
        return stmt.executeQuery("SELECT * FROM orders WHERE code = '" + orderCode + "'");
    }

    public DocumentBuilderFactory createXmlParser() {
        // Lỗ hổng High (A05:2021): DocumentBuilderFactory mặc định chưa vô hiệu hóa DOCTYPE/XXE
        return DocumentBuilderFactory.newInstance();
    }

    public byte[] hashPasswordLegacy(String password) throws Exception {
        // Lỗ hổng Medium (A02:2021): Sử dụng hàm băm yếu MD5
        MessageDigest md = MessageDigest.getInstance("MD5");
        return md.digest(password.getBytes("UTF-8"));
    }

    public Cipher createWeakCipher() throws Exception {
        // Lỗ hổng High (A02:2021): Chế độ mã hóa AES/ECB lộ mẫu dữ liệu
        return Cipher.getInstance("AES/ECB/PKCS5Padding");
    }
}
