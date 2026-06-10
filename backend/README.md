# RiskMFA - Risk-Based Multi-Factor Authentication System

## Overview

**RiskMFA** is a sophisticated authentication system that implements risk-based multi-factor authentication (MFA) combining:
- **Password Authentication** - Secure password hashing with bcryptjs
- **TOTP (Time-based One-Time Password)** - Google Authenticator compatible
- **Email OTP** - Additional verification for high-risk logins
- **Geolocation Risk Analysis** - Detects unusual login locations

## Features

✨ **Multi-Factor Authentication**
- Password-based login
- Time-based One-Time Passwords (TOTP)
- Email OTP for high-risk locations

🔐 **Security**
- AES-256 encryption for TOTP secrets
- Shamir's Secret Sharing for backup recovery
- JWT token-based session management
- Helmet.js for security headers
- Input validation and sanitization

📍 **Risk Assessment**
- Geolocation-based distance calculation
- Automatic risk level classification (LOW, MEDIUM, HIGH)
- Location history tracking

📊 **Audit & Monitoring**
- Comprehensive login attempt logging
- Risk-level tracking
- Distance-based anomaly detection

## Project Structure

```
backend/
├── src/
│   ├── config/
│   │   └── config.js              # Configuration management
│   ├── database/
│   │   └── database.js            # PostgreSQL connection & schema
│   ├── middleware/
│   │   ├── authMiddleware.js      # JWT authentication
│   │   └── errorHandler.js        # Error handling
│   ├── routes/
│   │   ├── authRoutes.js          # Registration endpoints
│   │   ├── loginRoutes.js         # Login & MFA endpoints
│   │   └── userRoutes.js          # Profile & dashboard endpoints
│   ├── services/
│   │   └── emailService.js        # Email operations
│   ├── utils/
│   │   ├── encryption.js          # AES encryption/decryption
│   │   ├── geolocation.js         # Distance & risk calculation
│   │   ├── logger.js              # Structured logging
│   │   └── validators.js          # Input validation
│   ├── server-new.js              # Express application
│   └── .env.example               # Environment variables template
├── package.json
└── .env                           # Configuration (NOT in git)
```

## Installation & Setup

### Prerequisites
- Node.js 16+
- PostgreSQL 12+
- Gmail account (for email OTP)

### Step 1: Clone & Install Dependencies

```bash
cd backend
npm install
```

### Step 2: Configure Environment Variables

```bash
cp .env.example .env
```

Edit `.env` with your actual values:

```env
PORT=3000
NODE_ENV=development

# PostgreSQL
PGHOST=localhost
PGPORT=5432
PGUSER=riskmfa_user
PGPASSWORD=your_secure_password
PGDATABASE=riskmfa

# JWT
JWT_SECRET=your_super_secret_jwt_key_min_32_chars

# Gmail (Use App-Specific Password)
EMAIL_USER=your_email@gmail.com
EMAIL_PASS=your_app_specific_password

# Encryption (Must be exactly 32 characters)
AES_SECRET_KEY=your_32_character_encryption_key_here
```

### Step 3: Create PostgreSQL Database

```sql
CREATE USER riskmfa_user WITH PASSWORD 'your_secure_password';
CREATE DATABASE riskmfa OWNER riskmfa_user;
GRANT ALL PRIVILEGES ON DATABASE riskmfa TO riskmfa_user;
```

### Step 4: Start the Server

```bash
npm start
```

Server will automatically initialize the database schema on startup.

## API Endpoints

### Authentication

#### Register
```http
POST /api/auth/register
Content-Type: application/json

{
  "email": "user@example.com",
  "password": "SecurePass123!",
  "latitude": 12.9716,
  "longitude": 77.5946
}
```

**Password Requirements:**
- Minimum 8 characters
- At least one uppercase letter
- At least one lowercase letter
- At least one number
- At least one special character (@$!%*?&)

**Response:**
```json
{
  "success": true,
  "message": "Account created. Scan the QR code with your authenticator app.",
  "qrImage": "data:image/png;base64,...",
  "userId": 1
}
```

### Login Flow

#### Step 1: Password Verification
```http
POST /api/login/login-password
Content-Type: application/json

{
  "email": "user@example.com",
  "password": "SecurePass123!"
}
```

#### Step 2: TOTP Verification
```http
POST /api/login/login-totp
Content-Type: application/json

{
  "email": "user@example.com",
  "token": "123456",
  "latitude": 12.9716,
  "longitude": 77.5946
}
```

**Response (Low-Risk):**
```json
{
  "verified": true,
  "jwtToken": "eyJhbGc...",
  "message": "Login successful",
  "riskLevel": "LOW",
  "distanceKm": 0.5
}
```

**Response (High-Risk):**
```json
{
  "verified": false,
  "requireEmailOtp": true,
  "message": "High-risk login detected. Email OTP sent for verification.",
  "riskLevel": "HIGH",
  "distanceKm": 1250.5
}
```

#### Step 3: Email OTP Verification (if HIGH-RISK)
```http
POST /api/login/verify-email-otp
Content-Type: application/json

{
  "email": "user@example.com",
  "otp": "123456"
}
```

### User Profile

#### Get Profile
```http
GET /api/user/profile
Authorization: Bearer <JWT_TOKEN>
```

**Response:**
```json
{
  "success": true,
  "user": {
    "id": 1,
    "email": "user@example.com",
    "last_latitude": 12.9716,
    "last_longitude": 77.5946,
    "last_risk": "LOW",
    "created_at": "2024-06-10T10:30:00Z",
    "updated_at": "2024-06-10T15:20:00Z"
  }
}
```

#### Get Login Attempts
```http
GET /api/user/login-attempts?limit=10&offset=0
Authorization: Bearer <JWT_TOKEN>
```

**Response:**
```json
{
  "success": true,
  "attempts": [
    {
      "risk_level": "LOW",
      "latitude": 12.9716,
      "longitude": 77.5946,
      "distance_km": 0.5,
      "success": true,
      "login_time": "2024-06-10T15:20:00Z"
    }
  ],
  "total": 42,
  "limit": 10,
  "offset": 0
}
```

## Risk Level Classification

| Risk Level | Distance | Action |
|-----------|----------|--------|
| **LOW** | < 50 km | Direct login |
| **MEDIUM** | 50-500 km | Allow with TOTP |
| **HIGH** | > 500 km | Require Email OTP |

## Security Features

### 🔒 Encryption
- **TOTP Secret**: AES-256-CBC encrypted
- **Backup Recovery**: Shamir's Secret Sharing (3 shares, 2 threshold)

### 🛡️ Authentication
- **Password**: bcryptjs with salt rounds 10
- **JWT**: HS256 with 1-hour expiration
- **OTP**: 6-digit codes expiring in 5 minutes

### 📋 Validation
- Email format validation
- Strong password requirements
- Geographic coordinate validation
- Input sanitization

## Logging

All events are logged to `logs/` directory:
- **info.log** - Information events
- **warn.log** - Warning events
- **error.log** - Error events
- **debug.log** - Debug information

Example log entry:
```json
{
  "timestamp": "2024-06-10T15:23:59.000Z",
  "level": "info",
  "message": "User logged in successfully",
  "email": "user@example.com",
  "riskLevel": "LOW"
}
```

## Environment Variables

| Variable | Type | Required | Example |
|----------|------|----------|---------|
| `PORT` | number | No | `3000` |
| `NODE_ENV` | string | No | `development` |
| `PGHOST` | string | Yes | `localhost` |
| `PGPORT` | number | Yes | `5432` |
| `PGUSER` | string | Yes | `riskmfa_user` |
| `PGPASSWORD` | string | Yes | `secure_password` |
| `PGDATABASE` | string | Yes | `riskmfa` |
| `JWT_SECRET` | string | Yes | `min 32 chars` |
| `EMAIL_SERVICE` | string | No | `gmail` |
| `EMAIL_USER` | string | Yes | `your_email@gmail.com` |
| `EMAIL_PASS` | string | Yes | `app_password` |
| `AES_SECRET_KEY` | string | Yes | `32 char key` |
| `CORS_ORIGIN` | string | No | `*` |

## Development

### Run with File Watching
```bash
npm run dev
```

### Run Tests
```bash
npm test
```

## Production Deployment

1. Set `NODE_ENV=production`
2. Use strong, unique environment variables
3. Enable HTTPS/SSL
4. Use environment variable manager (AWS Secrets Manager, HashiCorp Vault, etc.)
5. Set up log rotation and monitoring
6. Enable database backups
7. Use CORS restrictions
8. Implement rate limiting

## Security Best Practices

✅ **Do:**
- Store `.env` in a secrets manager
- Use HTTPS in production
- Enable database authentication
- Rotate JWT secrets regularly
- Monitor login attempts
- Implement rate limiting
- Use strong database passwords

❌ **Don't:**
- Commit `.env` to version control
- Use default credentials
- Disable CORS in production
- Expose error details to clients
- Log sensitive information
- Use weak passwords

## Troubleshooting

### Database Connection Error
```
Check PostgreSQL is running:
- Windows: psql -U postgres
- macOS: brew services start postgresql
- Linux: sudo systemctl start postgresql
```

### Email Not Sending
```
1. Verify Gmail credentials
2. Generate App-Specific Password
3. Check Gmail security settings
4. Verify SMTP settings in emailService.js
```

### TOTP Not Working
```
1. Verify system time is synchronized
2. Check TOTP secret is properly encrypted
3. Verify authenticator app time window
```

## Contributing

1. Create a new branch for features
2. Follow the existing code structure
3. Add error handling and logging
4. Test thoroughly before submitting PR

## License

ISC

## Support

For issues and questions, please open an issue in the repository.
