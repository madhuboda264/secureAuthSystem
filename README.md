# SecureAuth

SecureAuth is a Spring Boot REST API for user registration and login.
It uses BCrypt password hashing, server-side sessions, CSRF protection,
and role-based access control.

## What is included

- Register a new user
- Log in and log out
- Protect private API endpoints
- Check user and admin permissions
- Use BCrypt to store passwords safely
- Use CSRF protection for changing requests

## Requirements

- Java 21 or newer
- MySQL
- Maven

## Setup

Create the database:

```sql
CREATE DATABASE secureauth CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
```

Set the database details in PowerShell:

```powershell
$env:DB_URL = "jdbc:mysql://localhost:3306/secureauth"
$env:DB_USERNAME = "root"
$env:DB_PASSWORD = "<your-local-mysql-password>"
$env:SESSION_COOKIE_SECURE = "false"

.\mvnw.cmd spring-boot:run
```

Use `SESSION_COOKIE_SECURE=false` only for local HTTP testing.
Use `SESSION_COOKIE_SECURE=true` when the API uses HTTPS.

## Authentication flow

The API uses a CSRF token for registration, login, and logout requests.

### 1. Get a CSRF token

Request:

```http
GET /api/v1/auth/csrf
```

Keep the session cookie returned by the server.
Send the CSRF token in the `X-CSRF-TOKEN` header.

### 2. Register

Usernames must have 3 to 50 letters, digits, dots, underscores, or hyphens.

Passwords must have 12 to 72 characters and no more than 72 UTF-8 bytes.

Request:

```http
POST /api/v1/auth/register
Content-Type: application/json
X-CSRF-TOKEN: <token>

{
  "username": "sample-user",
  "email": "sample@example.com",
  "password": "a-long-example-password"
}
```

Every registered account receives the `ROLE_USER` role.
The password is changed into a BCrypt hash before it is stored.

### 3. Log in

Send the username and password:

```http
POST /api/v1/auth/login
Content-Type: application/json
X-CSRF-TOKEN: <token>

{
  "username": "sample-user",
  "password": "a-long-example-password"
}
```

The server creates a session and sets a session cookie.
Keep this cookie when calling protected endpoints.

### 4. Log out

Send the logout request with the CSRF token:

```http
POST /api/v1/auth/logout
X-CSRF-TOKEN: <token>
```

## Access control

| Endpoint | Who can access it |
| --- | --- |
| `GET /api/v1/public/health` | Everyone |
| `GET /api/v1/private/status` | Logged-in users |
| `GET /api/v1/user/profile` | Users and admins |
| `GET /api/v1/admin/dashboard` | Admins only |

Public registration cannot create an admin account.
Admins must be assigned through a controlled database process.

## Status codes

- `200`: The request was successful
- `400`: The submitted information is invalid
- `409`: The username or email already exists
- `401`: The user is not logged in
- `403`: The user does not have permission

## Run the tests

Run this command in PowerShell:

```text
.\mvnw.cmd test
```

The tests use an isolated H2 database. They do not need MySQL.

The test suite checks:

- Registration
- Duplicate usernames and emails
- Invalid input
- Password hashing
- Login and logout
- CSRF protection
- User and admin access
- Unauthorized and forbidden responses

## Test result

The following screenshot shows that all tests passed successfully.

![SecureAuth test result](docs/screenshots/test-result.png)
