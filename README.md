# 🎓 Student Management System (Python)

A modular and secure **Student Management System** built in Python.  
This project manages students, teachers, courses, enrollments, and grading through a clean console interface enhanced with **color-coded messages**, input validation, and strong authentication.

---

## 📌 Features

- **🔐 Admin Authentication**
  - Password hashing (bcrypt)
  - Password policy enforcement
  - Secure login system

- **👨‍🎓 Student Management**
  - Add, update, delete, and list students
  - Email & age validation
  - Student reports (enrollments + grades)

- **👩‍🏫 Teacher Management**
  - Add, update, delete, and list teachers
  - Email validation and password input support

- **📘 Course Management**
  - Create, update, and delete courses
  - Assign teachers
  - Credit validation (1–10)

- **📝 Enrollment & Grading**
  - Enroll students in courses
  - Assign grades using enrollment IDs

- **📂 Data Storage**
  - JSON-based persistent storage (`students.json`, `teachers.json`, `courses.json`, `accounts.json`)

- **🎨 UI / Experience**
  - Color-coded messages (`success`, `error`, `info`, `warning`)
  - Styled headings & subheadings
  - Clean CLI flow

---
```
## 📁 Project Structure

📦 project_root/
├── main.py
├── menu.py
├── auth.py
├── admin.py
├── student_service.py
├── course_service.py
├── teacher_service.py
├── report_service.py
├── enrollment_service.py
│
├── models/
│ ├── admin.py
│ ├── student.py
│ ├── course.py
│ ├── enrollment.py
│ └── teacher.py
│
├── utils/
│ ├── msg.py
│ ├── password_input.py
│ ├── password_policy.py
│ ├── password_hash.py
│ ├── validators.py
│ └── log.py
│
├── data/
│ ├── students.json
│ ├── teachers.json
│ ├── courses.json
│ ├── enrollments.json
│ └── accounts.json
│
└── storage.py
```

---

## ▶️ How to Run

1. Install Python 3.10+  
2. Install required modules:

```bash
pip install bcrypt
Run the system:

bash
Copy code
python main.py
```

🛡️ Security
Passwords are hashed using bcrypt

Strong password policy (min length, complexity)

No plain-text passwords stored anywhere

🤝 Contributing
Pull requests are welcome.
Feel free to open an issue for suggestions or bug reports.

📜 License
This project is released under the MIT License.

