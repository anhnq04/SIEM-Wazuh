# SIEM & Firewall LAB Project: Wazuh + pfSense

> Hệ thống Phân tích và Cảnh báo Sự kiện Bảo mật (SIEM) kết hợp Tường lửa hướng tới đối tượng doanh nghiệp vừa và nhỏ (SME).

Dự án mô phỏng việc triển khai một thiết kế kiến trúc bảo mật toàn diện trên nền tảng ảo hóa, kết nối sức mạnh của **pfSense** làm hệ thống quản lý kiểm soát lưu lượng biên và **Wazuh** làm trung tâm thu thập, cảnh báo (SIEM/XDR).

## 🌍 Kiến trúc Hệ thống (Topology)

Kiến trúc mạng được phân chia thành **3 vùng mạng (Zones)** cách ly chặt chẽ để cô lập rủi ro, tuân thủ nguyên tắc Network Segmentation:

```text
                     [ External / WAN ] 192.168.31.0/24
                                |
                   +-------------------------+
                   |     Attacker (Kali)     |
                   | IP: 192.168.31.32       |
                   +-------------------------+
                                |
                                | (WAN Bridged connection)
                                v
                   +-------------------------+
                   |   Firewall (pfSense)    |
                   | WAN: 192.168.31.13      |
                   | LAN: 10.0.2.1           |
                   | DMZ: 10.0.1.1           |
                   +-------------------------+
                     /                     \
      [ DMZ ] 10.0.1.0/24           [ LAN ] 10.0.2.0/24
                   /                         \---------------------\
                   v                         v                     v
       +-----------------------+   +-------------------+   +-------------------+
       |   Ubuntu Web Server   |   | Windows Workstation |   |   Wazuh Manager   |
       | IP: 10.0.1.30         |   | IP: 10.0.2.20     |   | IP: 10.0.2.10     |
       | (DVWA/ModSecurity)    |   | (Wazuh Agent)     |   | (SIEM Dashboard)  |
       +-----------------------+   +-------------------+   +-------------------+
```

## 🛠 Nền tảng Công nghệ Sử dụng

*   **Bộ Não SIEM (Wazuh 4.7.5):** Host trên môi trường Ubuntu, làm nhiệm vụ phân tích, đối chiếu tương quan sự kiện và quản trị cảnh báo.
*   **Trạm Định Tuyến & Tường Lửa (pfSense):** Xử lý Routing, NAT, Firewall Rules và `Syslog Forwarding`.
*   **Mục tiêu Giám sát (Endpoints):**
    *   `Ubuntu Web Server` (Apache/Nginx) chạy dịch vụ DVWA được ảo vệ bởi WAF ModSecurity.
    *   `Windows 10 Workstation` đại diện cho máy trạm thông thường người dùng cuối. 
*   **Công cụ Tấn Công (Kali Linux):** Khởi tạo tình huống dò quét và giả lập kịch bản tấn công trên không gian mạng sử dụng (`Nmap`, `Hydra`, `Metasploit`...).

## 🎯 Các Tính năng và Nhiệm vụ Cốt Lõi

1.  **Syslog & Agent-based Forwarding**: Xây dựng tiến trình gom log (Log Management), điều hướng System event, WAF log từ pfSense, Ubuntu và Windows trả về Wazuh qua các kênh TCP/UDP.
2.  **Chuẩn Hóa Dữ cập Liệu (Parsing/Decoding)**: Ứng dụng chức năng `Decoder` tích hợp của Wazuh để tự động nhận dạng, phân mảnh luồng logs phi định dạng phức tạp thành các cột theo key-value rõ ràng quản lý chuẩn mực từ Dashboard.
3.  **Tối ưu Custom Ruleset**: Lập trình bộ luật tùy chỉnh (`local_rules.xml`). 
    *   Phân tích dựa trên thuật toán tính Tần suất/Khoảng thời gian (`frequency` / `timeframe`).
    *   Kích hoạt các mức Cảnh báo cao (Level 12) hoặc gộp nhóm cảnh báo nhằm chống lại hội chứng Alert Fatigue.
4.  **Phát hiện Web Brute-force & SQLi**: Triển khai kịch bản dùng Hydra để Brute-force Web Form HTTP Cleartext và kiểm tra tính bắt giữ/nhận diện thông báo tương quan của hệ thống đồ án.

## 🚀 Hướng Phát triển (Future Scopes)
Dự án có nền tảng để sẵn sàng cho các pha nâng cấp lớn:
*   Đẩy mạnh **SOAR (Active Response)** giúp SIEM tương tác API trực tiếp ngược lại pfSense để ngắt/Block kết nối IP bất chính ngay lập tức.
*   Tích hợp OSINT / Threat Intelligence (như VirusTotal).
*   Triển khai giám sát xâm nhập File (FIM) bằng Rootkit detection.

---
*Báo cáo dự án chi tiết có thể được xem ở tệp `report.md`*.