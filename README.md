# Frontend

## 1. Giới thiệu dự án (Project Overview)

Hệ thống hỗ trợ tự động đọc email từ hộp thư Gmail, phân loại và lọc ra các email không cần thiết dựa trên cấu hình và AI (Gemini), thực hiện dọn dẹp (chuyển vào thùng rác), sau đó tổng hợp thành một email báo cáo gửi lại cho người dùng về số lượng và danh sách các email đã được xử lý.

---

## 2. Công nghệ sử dụng (Tech Stack)

### Backend
- **Language / Framework:** Java 25, Spring Boot, Maven
- **Database:** MongoDB 9.0.9 (MongoDB Compass / MongoDB Atlas) — Spring Data MongoDB (5.12 – 5.13)
- **Automation:** Spring Scheduler
- **AI Integration:** Gemini API (API Key)
- **Mail Integration:** Gmail API
- **Authorization:** OAuth 2.0

### Frontend
- **Framework / Build Tool:** React, TypeScript, Vite
- **Runtime:** NodeJS

### Tools
- **API Testing:** Postman

---

## 3. Phân công & Chức năng (Features)

### Member 1: Authentication & Mail Processing
- **Authentication:** Sign up, Login, Logout, Forgot / Reset Password
- **Profile:** Manage Profile
- **Mail Integration (Google OAuth 2.0):** Connect / Disconnect / Switch Gmail
- **Token Management:** Access & Refresh Token Management
- **Email Processing:**
  - Scan Emails
  - AI Email Classification
  - Move Emails to Trash
  - Manual Cleaning *(đang cân nhắc)*
  - Preview Cleaning (Dry Run)

### Member 2: Configuration & Automation
- **Manage Cleaning Settings:**
  - Loại email cần dọn (Which kind)
  - Lịch chạy dọn dẹp (Cleaning Schedule)
  - Bật / tắt tự động hóa (Automation enabled / disabled)
  - Bật / tắt gửi email báo cáo sau khi dọn (Send Report emails after cleaning)
  - Khác: 
- **Manage Whitelist / Blacklist:** Quản lý danh sách người gửi hoặc domain luôn được giữ lại hoặc ưu tiên dọn (giảm việc để model phải classify/clarify)
- **Automation & Reporting:**
  - Automatic Cleaning
  - Send Email Reports After Cleaning
- **Monitoring:**
  - View Cleaning History, History Details
  - Dashboard & Statistics (Cleaning Statistics, Automation Status, v.v.)

---

## 4. Yêu cầu môi trường (Prerequisites)

- Java 25
- Maven: 
- NodeJS: 
- MongoDB 9.0.9 (Local / Compass hoặc Atlas)
- Google Cloud Project (Gmail API & OAuth 2.0): 
- Gemini API Key: 

---

## 5. Cấu trúc thư mục (Project Structure)


---

## 6. Cấu hình biến môi trường (Environment Variables)


---

## 7. Hướng dẫn cài đặt & Chạy local (Getting Started)


---

## 8. Tài liệu API (API Documentation)


---

## 9. Quy tắc làm việc Git (Git Workflow)


---

## 10. Thành viên nhóm (Team Members)

- Member 1: CandiesDo
- Member 2: S-Khaiser
  
---

