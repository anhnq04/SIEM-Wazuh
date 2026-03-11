# BÁO CÁO ĐỒ ÁN
## ĐỀ TÀI: TRIỂN KHAI HỆ THỐNG PHÂN TÍCH VÀ CẢNH BÁO SỰ KIỆN BẢO MẬT (SIEM) VỚI WAZUH VÀ PFSENSE

---

# MỤC LỤC
1. [CHƯƠNG 1: TỔNG QUAN VÀ MỤC TIÊU](#chương-1-tổng-quan-và-mục-tiêu)
2. [CHƯƠNG 2: KIẾN TRÚC HỆ THỐNG VÀ LAB THỰC NGHIỆM](#chương-2-kiến-trúc-hệ-thống-và-lab-thực-nghiệm)
3. [CHƯƠNG 3: TRIỂN KHAI VÀ TÍCH HỢP QUẢN LÝ LOG (Log Management Lifecycle)](#chương-3-triển-khai-và-tích-hợp-quản-lý-log-log-management-lifecycle)
4. [CHƯƠNG 4: THỰC NGHIỆM KỊCH BẢN TẤN CÔNG VÀ PHÁT HIỆN TÙY CHỈNH](#chương-4-thực-nghiệm-kịch-bản-tấn-công-và-phát-hiện-tùy-chỉnh)
5. [CHƯƠNG 5: KẾT LUẬN VÀ HƯỚNG CẢI TIẾN TRONG TƯƠNG LAI](#chương-5-kết-luận-và-hướng-cải-tiến-trong-tương-lai)

---

## CHƯƠNG 1: TỔNG QUAN VÀ MỤC TIÊU

### 1.1. Đặt vấn đề: Tại sao VPN/Firewall là chưa đủ?
Trong kỷ nguyên số hóa, các cuộc tấn công mạng ngày càng tinh vi và phức tạp. Việc phụ thuộc hoàn toàn vào các giải pháp phòng thủ vòng ngoài (perimeter defense) như Tường lửa (Firewall) hay Mạng riêng ảo (VPN) mang lại những rủi ro đáng kể. Tường lửa chủ yếu hoạt động theo mô hình cho phép/ngăn chặn (permit/deny) dựa trên IP, Ports hay Application, nhưng không có khả năng đi sâu vào hành vi của một phiên giao dịch hợp lệ. Chẳng hạn, một gói tin HTTP có thể vượt qua cổng 80/443 của Firewall một cách hợp lệ nhưng lại chứa mã độc hoặc payload tấn công SQL Injection.

Bên cạnh đó, khi hạ tầng xuất hiện nhiều tài nguyên (Web server, Workstation, Firewall,...), một sự cố bảo mật thường để lại dấu vết rải rác. Firewall chỉ hiển thị kết nối mạng bị chặn, trong khi System Log trên Server lại ghi nhận tiến trình bị sửa đổi. Do đó, việc thiếu hụt tầm nhìn toàn cảnh (Visibility) và sự tương quan (Correlation) giữa các tập log làm cho quá trình điều tra sự cố trở nên rời rạc, chậm chạp.

Đây chính là lý do sự xuất hiện của giải pháp **SIEM (Security Information and Event Management)** là bắt buộc. SIEM thu gom log từ bức tranh toàn cảnh, ráp nối manh mối (correlation), và cảnh báo thông minh dựa trên hành vi tổng hợp.

### 1.2. Giới thiệu công nghệ
Trong khuôn khổ dự án lab này, dự án ưu tiên lựa chọn sự kết hợp giữa hai giải pháp lõi mã nguồn mở để xây dựng nên một hệ sinh thái an toàn thông tin khép kín:
*   **pfSense (Edge Security):** Đóng vai trò là Tường lửa thế hệ mới (Next-Gen Firewall / Router), điều hướng và kiểm soát luồng giao thông ở biên mạng với khả năng mở rộng mạnh mẽ.
*   **Wazuh (Open-source SIEM/XDR):** Giữ vai trò là bộ não phân tích chuyên sâu. Wazuh không chỉ làm nhiệm vụ SIEM thu thập syslog và phân tích tập trung mà còn cung cấp khả năng EDR (Endpoint Detection and Response) qua các tác nhân (Agents) cài đặt trên các máy trạm. Khả năng tương thích nền tảng, tích hợp chuẩn Mitre ATT&CK gốc và quản lý tập trung linh hoạt khiến Wazuh tối ưu cho mô hình dự án đề ra.

### 1.3. Mục tiêu dự án
Dự án được triển khai với 3 mục tiêu cốt lõi:
1.  **Triển khai hạ tầng ảo hóa phân vùng an toàn (Network Segmentation):** Tách bạch rõ ràng vùng mạng thiết yếu bằng pfSense để cô lập vùng DMZ (dịch vụ công khai Web) và Internal LAN (mạng nội bộ người dùng & Quản trị).
2.  **Thu thập Log đa nền tảng tập trung:** Cấu hình khả năng thu gom Log từ nhiều môi trường (Windows, Linux, thiết bị mạng pfSense) đẩy về Wazuh Manager xử lý.
3.  **Tối ưu và phát triển Bộ luật cảnh báo tùy chỉnh (Custom Ruleset):** Thay vì bị động dựa vào luồng Log thô mặc định có sẵn, dự án đi sâu vào việc thiết lập các "Custom Rules" cảnh báo nhằm phát hiện các kịch bản tấn công với độ chính xác và tin cậy cao.

---

## CHƯƠNG 2: KIẾN TRÚC HỆ THỐNG VÀ LAB THỰC NGHIỆM

### 2.1. Sơ đồ mạng (Topology)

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

Hệ thống Lab được mô phỏng theo chuẩn kiến trúc doanh nghiệp với sự can thiệp của thiết bị định tuyến trung tâm là pfSense. Sơ đồ chia làm 3 vùng mạng Layer 2/Layer 3 rõ rệt phục vụ những đối tượng khác nhau:
*   **External / WAN (Attacker Zone - 192.168.31.0/24):** Mạng Bridge giả lập hạ tầng mạng độc hại/môi trường Internet bên ngoài, nơi đặt máy công cụ kiểm thử bảo mật (Kali Linux).
*   **DMZ (Host-only - 10.0.1.0/24):** Vùng mạng biệt lập (Demilitarized Zone) chứa các Server cung cấp dịch vụ công khai ra ngoài (Ubuntu Web Server cài DVWA và ModSecurity).
*   **Internal LAN (Host-only - 10.0.2.0/24):** Vùng mạng nội bộ được che giấu sau Firewall, chứa máy tính người dùng cuối (Windows 10 Workstation) và thành phần quản trị lõi của hệ thống giám sát phân tích (Wazuh Manager).

### 2.2. Quy hoạch IP và Máy ảo (VM)
Hệ thống sử dụng nền tảng tạo khối hạ tầng tính toán. Thông số tài nguyên và cấu hình mạng (IP) được thiết lập một cách cụ thể:

| Vai trò - Hostname | Dải Mạng (Vùng) | Phân mảnh IP | Hệ điều hành | Tài nguyên (CPU/RAM dự kiến) | Dịch vụ được cài đặt cốt lõi |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Attacker** | WAN | 192.168.31.32 | Kali Linux | 2 vCPU / 2GB RAM | Bộ công cụ kiểm thử (Nmap, Metasploit, Hydra...) |
| **Firewall (pfSense)** | WAN / LAN / DMZ | WAN: 192.168.31.13<br>LAN: 10.0.2.1<br>DMZ: 10.0.1.1 | FreeBSD (pfSense) | 1 vCPU / 1GB RAM | Routing, Firewall Rules, NAT, Syslog Forwarding |
| **WebServer** | DMZ | 10.0.1.30 | Ubuntu 24.04 | 2 vCPU / 2GB RAM | Nginx/Apache, DVWA, ModSecurity (Web Application Firewall), Wazuh Agent |
| **Windows Workstation** | Internal LAN | 10.0.2.20 | Windows 10 | 2 vCPU / 4GB RAM | Máy trạm người dùng giả lập phòng ban, Syslog, Wazuh Agent |
| **SIEM (Manager)** | Internal LAN | 10.0.2.10 | Wazuh v4.7.5 | 4 vCPU / 8GB RAM | Wazuh Manager, Wazuh Indexer, Dashboard |

---

## CHƯƠNG 3: TRIỂN KHAI VÀ TÍCH HỢP QUẢN LÝ LOG (Log Management Lifecycle)

Quá trình xử lý luồng sự kiện bảo mật xuyên suốt của dự án được định nghĩa theo một vòng đời ba bước nghiêm ngặt, chuyển hóa từ dữ liệu thô (Log nguyên bản) thành thông tin cảnh báo hữu ích phục vụ xử lý: Thu thập (Collection) -> Chuẩn hóa (Parsing/Decoding) -> Phân tích (Analysis & Ruleset).

### 3.1. Giai đoạn Thu thập (Collection)
Nhằm duy trì dòng chảy thông tin ổn định, Wazuh cần thu nhận sự kiện từ ba thành phần cốt lõi thông qua các phương thức điều phối:
*   **Trên pfSense (Agentless Syslog Forwarding):** Do đặc thù pfSense không hỗ trợ duy trì trực tiếp package Wazuh Agent truyền thống một cách dễ dàng, cấu hình Syslog Forwarding gốc của FreeBSD được sử dụng trên pfSense WebGUI. pfSense sẽ liên tục đóng gói các luồng log (system rules, firewall block/pass logs) đẩy về máy chủ Wazuh Manager IP `10.0.2.10` thông qua giao thức **Syslog UDP Port 514**.
*   **Trên Windows 10 & Ubuntu WebServer (Wazuh Agent-Based):** Ngược lại với pfSense, các hệ điều hành Endpoint phổ thông được cài đặt trực tiếp tiến trình dịch vụ Wazuh Agent. Agent trên mỗi nền tảng sẽ làm nhiệm vụ trích xuất Windows Event Logs (Security/System/Application trên Windows 10) và Nginx/Modsecurity Logs (Log File trên Ubuntu 24.04). Các luồng thông tin thu thập được sẽ đóng gói qua kênh kết nối bảo mật nội bộ và chuyển tiếp song song về Wazuh Manager qua **TCP Port 1514**. Khả năng thu thập mục tiêu của tác nhân được thay đổi linh hoạt thông qua tệp cấu hình `ossec.conf`.

### 3.2. Giai đoạn Chuẩn hóa (Parsing/Decoding)
> *Dữ liệu khi mới đẩy về dưới chuẩn Syslog UDP hoặc TCP đều chỉ tồn tại dưới dạng chuỗi ký tự (Text string) phi tổ chức. Wazuh sử dụng chức năng bộ giải mã "Decoder" (được tích hợp sẵn) để phân mảnh chuỗi String thành cấu trúc lưu trữ chuẩn dạng key-value JSON nhằm quản lý dữ liệu hiệu quả (Field-based management).*

Đối với các hệ thống phổ thông như SSH, pfSense hay Web Server, Wazuh cung cấp sẵn thư viện Decoder mặc định đồ sộ. Hệ thống có thể tự động nhận dạng và phân tách các trường thông tin quan trọng từ raw log thành các trường (fields) như địa chỉ IP nguồn (`srcip`), người dùng (`user`), hay giao thức (`protocol`). Việc chuẩn hóa thành công giúp toàn bộ dữ liệu hiện nguyên trạng rõ ràng trên các cột và biểu đồ phân tích của Wazuh Dashboard để phục vụ truy vết.

### 3.3. Phân tích Dữ liệu và Thiết lập Bộ Luật (Analysis & Alerting Rules)
Sau khi hệ thống Decoder hoạt động chuẩn hóa trích xuất IP và hành vi, hệ thống tập trung xây dựng cơ chế giám sát điều kiện kích hoạt cảnh báo lưu trong `local_rules.xml`.
*   **Tổng quan Cấu trúc Ruleset:** Một Rule tùy tủy trong Wazuh thường khởi tạo với Rule ID dành riêng cho người dùng (ID từ 100000 trở đi) để tránh xung đột với thư viện Root. Rule sở hữu tham số `level` đánh giá độ nghiêm trọng (từ 1 đến 15), được đối chiếu dựa vào khai báo trường điều kiện `<decoded_as>` (Nhận dạng Decoder) hoặc `<match>` (Khớp với lệnh string báo động nào đó của mã độc).

Nhằm nâng cao chất lượng vận hành SOC, dự án thiết kế hai hệ thống Rule kỹ thuật nâng cao sau:
*   **Khai triển Custom Rules - Ghi đè Cấp độ Đe Dọa (Level Overwriting):** Trạng thái ModSecurity đã chặn thành công Access Denied có thể xem là một thông tin cảnh báo hữu ích nhưng mức độ nghiêm trọng lại thấp so với tính khẩn cấp của việc có đối tượng đang dò lỗi hệ thống trực diện. Dự án định nghĩa Rule ghi đè cảnh báo gốc để nâng (Overwriting) Level của các Log mang nội dung "ModSecurity: SQL Injection attempt" từ nginx lên mức báo động Critical (Level 12+).
*   **Khai triển Custom Rules - Đo lường Tần suất Tấn Công (Frequency/Threshold Analysis):** Luật cảnh báo phân tích hành vi tấn công lặp. Sử dụng thẻ khai báo `<if_matched_sid>` kết hợp thuật toán đếm `<frequency>` và giới hạn thời gian `<timeframe>`. Điển hình với kịch bản Brute-force: *"Nếu Rule phát hiện từ chối đăng nhập (VD: SSH Fail hoặc HTTP 403 Forbidden) xuất hiện với tần suất 5 lần (`frequency=5`) liên tiếp trong khung 60 giây (`timeframe=60`) kích hoạt trên cùng một địa chỉ IP thuộc về Attacker (`same_source_ip`) -> Tự động phát sinh cảnh báo Level 10 'Brute-force SSH/Web Attack Detected - Possible Enumeration'."* Mẫu báo động này giảm thiếu lượng cảnh báo rác, chỉ đánh động khi kẻ thù chủ ý tấn công thay vì nhầm địa chỉ một lần.

---

## CHƯƠNG 4: THỰC NGHIỆM KỊCH BẢN TẤN CÔNG VÀ PHÁT HIỆN TÙY CHỈNH

Chương này trình bày chi tiết một kịch bản tấn công tiêu biểu được thực hiện trong môi trường Lab, qua đó thể hiện rõ năng lực phát hiện, cảnh báo và tương quan sự kiện của hệ thống SIEM Wazuh thông qua các bộ luật tùy chỉnh (Custom Rules).

### 4.1. Kịch bản: Tấn công SSH Brute-force

**1. Mô tả kịch bản**
Kẻ tấn công nhận thấy dịch vụ SSH (Port 22) đang mở trên Ubuntu Web Server hoặc truy cập được từ bên ngoài của pfSense và tiến hành dùng công cụ tự động để dò dẫm mật khẩu với tài khoản `root` hoặc các tài khoản quản trị khác.

**2. Thực hiện tấn công (Từ máy Attacker - Kali Linux)**
Sử dụng công cụ `hydra` kết hợp với từ điển mật khẩu phổ biến (`rockyou.txt`) để dò mật khẩu dịch vụ SSH:
```bash
hydra -l root -P /usr/share/wordlists/rockyou.txt ssh://10.0.1.30 -t 4
```

**3. Xây dựng Custom Rule trên Wazuh**
Mặc định, Wazuh có sẵn rule `5712` để bắt các trường hợp đăng nhập SSH thất bại. Tuy nhiên, để hệ thống dễ dàng phân loại và làm nổi bật "chiến dịch" tấn công có chủ đích (kẻ tấn công cố tình thử quá nhiều lần bằng công cụ tự động thay vì chỉ là người dùng gõ nhầm mật khẩu), hệ thống được cấu hình tập luật tùy chỉnh. Rule này sẽ gộp các sự kiện và đẩy lên mức cảnh báo cực kỳ nghiêm trọng (Level 12) khi có quá nhiều thông báo thất bại trong thời gian ngắn.

Đoạn mã cấu hình được thêm vào file `/var/ossec/etc/rules/local_rules.xml` trên Wazuh Manager:
```xml
<group name="syslog,sshd,">
  <!-- Custom rule cho SSH Brute-force tần suất cao: 10 lần sai trong 60 giây -->
  <rule id="100020" level="12" frequency="10" timeframe="60">
    <!-- if_matched_sid là rule SSH failed login mặc định 5760 -->
    <if_matched_sid>5760</if_matched_sid>
    <same_source_ip />
    <description>Custom Alert: Phát hiện tấn công SSH Brute-force tần suất cao từ IP $(srcip)</description>
    <mitre>
      <id>T1110.001</id>
    </mitre>
    <group>authentication_failures,pci_dss_10.2.4,pci_dss_10.2.5,</group>
  </rule>
</group>
```

**4. Biểu hiện cảnh báo trên SIEM (Wazuh Dashboard)**
Khi kịch bản tấn công diễn ra, quản trị viên quan sát thấy các hiện tượng sau trên Wazuh Dashboard:
*   **Tab Security events:** Nổi bật hiển thị cảnh báo **Level 12** với thông báo màu đỏ khẩn cấp: *"Custom Alert: Phát hiện tấn công SSH Brute-force tần suất cao từ IP..."*.
*   **Tương quan sự kiện (Correlation & Grouping):** Thuật toán tính tần suất (`frequency`) của Wazuh đã hoạt động chính xác. Nó tự động gom tất cả các log `sshd` mật khẩu sai (thất bại rời rạc) được gửi lên liên tục lại một cụm chung gọn gàng dưới một cảnh báo nguyên nhân gốc lớn, giúp đội ngũ SOC không bị ngộp (alert fatigue) bởi hàng trăm dòng log lẻ tẻ sinh ra từ kết quả chạy tự động của công cụ `hydra`.
*   **Đề xuất tích hợp tự động phản ứng (Active Response):** Dựa trên thẻ nhóm `<group>` và Rule mang cảnh báo Level 12 (mức độ hiểm họa) đã được cấu hình, hệ thống quản trị hiện tại hoàn toàn có thể sử dụng cảnh báo này làm sự kiện kích hoạt (trigger) để chạy script **Active Response**. Hành động này sẽ tự động ra lệnh (command) trực tiếp đổ rule chặn IP xuống iptables/firewall của Webserver hoặc Firewall pfSense để cách ly ngắt kết nối IP của kẻ tấn công ngay lập tức dựa trên thông số `$(srcip)`.

---

## CHƯƠNG 5: KẾT LUẬN VÀ HƯỚNG CẢI TIẾN TRONG TƯƠNG LAI

### 5.1. Kết luận
Dự án đã triển khai thành công mô hình hệ thống phân tích và cảnh báo sự kiện bảo mật (SIEM) mã nguồn mở, rất phù hợp cho doanh nghiệp vừa và nhỏ (SME) hoặc môi trường thực hành SOC. Sự kết hợp giữa pfSense (kiểm soát vòng ngoài và định tuyến) và Wazuh (thu thập, phân tích log tập trung) đã chứng minh được hiệu quả thực tế thông qua các khía cạnh:
*   Mô phỏng thành công các vùng mạng tách biệt (LAN, DMZ, WAN), đảm bảo cô lập rủi ro và tuân thủ nguyên tắc Network Segmentation.
*   Thu thập và đồng bộ hóa thành công nhiều nguồn log đa dạng và phức tạp (Event Logs của Windows, Nginx/ModSecurity của Ubuntu, Syslog của thiết bị mạng pfSense).
*   Đặc biệt, dự án không chỉ dừng lại ở việc cài đặt tool (Install & Next) mà đã đi sâu vào việc làm chủ nền tảng thông qua tác cấu hình các **Custom Rules** (phân tích tần suất, gộp nhóm hành vi, đè cấp độ cảnh báo) để giám sát và định nghĩa lại cảnh báo. Nhờ đó, hệ thống phản ứng nhạy bén và chính xác với kịch bản tấn công thực tế như Brute-force.

Hệ thống bước đầu đã loại bỏ được hạn chế của các giải pháp phòng thủ đơn lẻ dạng Silo, cung cấp cho quản trị viên một bức tranh toàn cảnh (Visibility) về trạng thái an ninh mạng. Đồng thời, qua thuật toán gộp nhóm, dự án đã giảm thiểu lượng cảnh báo rác (Alert Fatigue) - một trong những "nỗi đau" lớn nhất của các trung tâm điều hành an ninh mạng (SOC) hiện nay.

### 5.2. Hướng cải tiến trong tương lai
Mặc dù đã đạt được các mục tiêu cốt lõi, mạng lưới giám sát vẫn có thể được mở rộng và hoàn thiện hơn để tiệm cận với chuẩn doanh nghiệp lớn (Enterprise):
1.  **Triển khai Active Response (Phản ứng tự động - SOAR):** Hiện tại hệ thống mới chủ yếu làm tốt vai trò Detection (Phát hiện). Tương lai dự án sẽ tích hợp mạnh mẽ khả năng tự động hóa phản hồi. Ví dụ: Khi Wazuh phát hiện IP dò quét hoặc Brute-force, nó sẽ trực tiếp chọc API đẩy rule chặn (Block) thẳng xuống pfSense hoặc cấu hình Iptables trên máy chủ đích để ngay lập tức cắt đứt kết nối.
2.  **Tích hợp Threat Intelligence (Dữ liệu tình báo đe dọa):** Kết nối Wazuh thông qua API với các nền tảng chia sẻ dữ liệu tình báo (OSINT) như VirusTotal, AlienVault OTX hay MISP. Việc này giúp SIEM tự động đối chiếu và cảnh báo ngay khi thấy mạng nội bộ giao tiếp với các IP/Hash/Domain độc hại đã được thế giới ghi nhận, thay vì chỉ dựa vào luật (rules) phân tích cục bộ.
3.  **Giám sát tính toàn vẹn của file (FIM) & Vulnerability Detector:** Bật và tối ưu hóa thêm module theo dõi sự thay đổi của file hệ thống nhạy cảm (như `/etc/passwd` trên Linux hoặc `C:\Windows\System32` trên Windows) để bắt hành vi xâm nhập Rootkit. Đồng thời sử dụng Wazuh để tự động định kỳ dò quét lỗ hổng phần mềm đã biết (CVE) trên tất cả các Endpoint.
4.  **Triển khai nền tảng trực quan hóa nâng cao:** Mặc dù Wazuh Dashboard (dựa trên OpenSearch) đã khá đầy đủ, việc xây dựng và tùy biến các Custom Dashboard trực quan bằng Grafana riêng biệt cho từng cấp độ quản lý (Ví dụ: Dashboard mảng vĩ mô cho C-level, Dashboard chi tiết log cho SOC Analyst Tier 1, Tier 2) sẽ giúp tối ưu hóa đáng kể luồng công việc điều tra sự cố.
