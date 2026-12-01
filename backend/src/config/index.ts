import dotenv from 'dotenv';
dotenv.config();

export const config = {
  port: parseInt(process.env.PORT || '3000', 10),
  jwtSecret: process.env.JWT_SECRET || 'super-secret-payroll-saas-jwt-key-peru-2026-rtipiani',
  jwtExpiresIn: process.env.JWT_EXPIRES_IN || '12h',
  superAdminEmail: process.env.SUPERADMIN_EMAIL || 'rtipiani@gmail.com',
  storage: {
    endpoint: process.env.AWS_ENDPOINT_URL_S3,
    accessKeyId: process.env.AWS_ACCESS_KEY_ID,
    secretAccessKey: process.env.AWS_SECRET_ACCESS_KEY,
    region: process.env.AWS_REGION || 'us-east-2',
    bucket: process.env.STORAGE_BUCKET || 'assets',
  },
  recaptcha: {
    siteKey: process.env.RECAPTCHA_SITE_KEY || '6Lcf9S8uAAAAAJYaiFmjWIj4fdV-2syZ8v5UTywo',
    secretKey: process.env.RECAPTCHA_SECRET_KEY || '6Lcf9S8uAAAAAFiPFtDdAMfdI5f9cQ_7KHEa6439',
  },
};
