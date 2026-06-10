// Email validation
export const isValidEmail = (email) => {
  const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
  return emailRegex.test(email);
};

// Password strength validation
export const isStrongPassword = (password) => {
  // Minimum 8 chars, at least one uppercase, one lowercase, one number, one special char
  const passwordRegex =
    /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[@$!%*?&])[A-Za-z\d@$!%*?&]{8,}$/;
  return passwordRegex.test(password);
};

// OTP validation
export const isValidOTP = (otp) => {
  return /^\d{6}$/.test(otp);
};

// TOTP token validation
export const isValidTOTPToken = (token) => {
  return /^\d{6}$/.test(token);
};

// Coordinate validation
export const isValidCoordinates = (latitude, longitude) => {
  const lat = parseFloat(latitude);
  const lon = parseFloat(longitude);

  return (
    !isNaN(lat) &&
    !isNaN(lon) &&
    lat >= -90 &&
    lat <= 90 &&
    lon >= -180 &&
    lon <= 180
  );
};

export default {
  isValidEmail,
  isStrongPassword,
  isValidOTP,
  isValidTOTPToken,
  isValidCoordinates,
};
