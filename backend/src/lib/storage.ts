import { S3Client, PutObjectCommand, GetObjectCommand, DeleteObjectCommand } from '@aws-sdk/client-s3';
import { getSignedUrl } from '@aws-sdk/s3-request-presigner';
import { config } from '../config/index.js';

export const s3 = new S3Client({
  endpoint: config.storage.endpoint,
  region: config.storage.region,
  credentials: {
    accessKeyId: config.storage.accessKeyId || '',
    secretAccessKey: config.storage.secretAccessKey || '',
  },
  forcePathStyle: true,
});

export const DEFAULT_BUCKET = config.storage.bucket;

/**
 * Sube un archivo a Neon Object Storage
 */
export async function uploadFile(
  key: string,
  body: Buffer | Uint8Array | Blob | string,
  contentType?: string,
  bucket: string = DEFAULT_BUCKET
) {
  const command = new PutObjectCommand({
    Bucket: bucket,
    Key: key,
    Body: body,
    ContentType: contentType,
  });

  await s3.send(command);
  return { key, bucket };
}

/**
 * Genera una URL firmada de descarga / visualización temporal (por defecto 1 hora)
 */
export async function getFileSignedUrl(
  key: string,
  expiresInSeconds: number = 3600,
  bucket: string = DEFAULT_BUCKET
): Promise<string> {
  const command = new GetObjectCommand({
    Bucket: bucket,
    Key: key,
  });

  return await getSignedUrl(s3, command, { expiresIn: expiresInSeconds });
}

/**
 * Elimina un objeto de Neon Object Storage
 */
export async function deleteFile(key: string, bucket: string = DEFAULT_BUCKET) {
  const command = new DeleteObjectCommand({
    Bucket: bucket,
    Key: key,
  });

  return await s3.send(command);
}
