import nodemailer from 'nodemailer';
import config from '../config/config.js';
import logger from '../utils/logger.js';

const transporter = nodemailer.createTransport({
  service: config.email.service,
  auth: {
    user: config.email.user,
    pass: config.email.pass,
  },
});

export const sendEmailOTP = async (email, otp) => {
  try {
    const mailOptions = {
      from: `"SecureAuth" <${config.email.user}>`,
      to: email,
      subject: 'High-Risk Login Verification Code',
      html: `
        <div style="font-family: Arial, sans-serif; max-width: 600px; margin: 0 auto;">
          <h2 style="color: #d32f2f;">🔒 High-Risk Login Attempt Detected</h2>
          <p>We detected a login attempt from an unusual location.</p>
          <div style="background-color: #f5f5f5; padding: 15px; border-radius: 5px; margin: 20px 0;">
            <p style="margin: 0; color: #666;">Your verification code:</p>
            <p style="font-size: 24px; font-weight: bold; color: #1976d2; margin: 10px 0;">${otp}</p>
          </div>
          <p style="color: #999; font-size: 12px;">This code expires in ${config.risk.otpExpiryMinutes} minutes.</p>
          <p style="color: #999; font-size: 12px;">If you didn't attempt this login, please secure your account immediately.</p>
        </div>
      `,
    };

    await transporter.sendMail(mailOptions);
    logger.info('Email OTP sent', { email });
  } catch (error) {
    logger.error('Failed to send email OTP', {
      email,
      error: error.message,
    });
    throw error;
  }
};

export default { sendEmailOTP };
