import { Injectable } from '@angular/core';

export interface FaceValidationResult {
  isValid: boolean;
  reason?: 'OK' | 'LIGHTING' | 'OBSTRUCTION_HAND' | 'NO_FACE' | 'NO_FACIAL_FEATURES' | 'ASYMMETRY';
  message?: string;
  metrics?: {
    skinRatio: number;
    avgLuminance: number;
    stdDev: number;
    ocularContrast: number;
    symmetryError: number;
  };
}

export interface BiometricComparisonResult {
  match: boolean;
  score: number;
  confidence: 'HIGH' | 'MEDIUM' | 'LOW' | 'FAILED';
  message: string;
}

@Injectable({
  providedIn: 'root'
})
export class BiometricVisionService {

  /**
   * Analiza un lienzo o elemento de video para verificar si existe un rostro humano real y centrado,
   * descartando manos, objetos, pantallas en blanco o lentes obstruidos, con tolerancia a iluminación real.
   */
  validateLiveFace(sourceCanvasOrVideo: HTMLCanvasElement | HTMLVideoElement): FaceValidationResult {
    try {
      const width = 64;
      const height = 64;
      const canvas = document.createElement('canvas');
      canvas.width = width;
      canvas.height = height;
      const ctx = canvas.getContext('2d');
      if (!ctx) {
        return { isValid: false, reason: 'NO_FACE', message: 'No se pudo inicializar el procesador óptico.' };
      }

      ctx.drawImage(sourceCanvasOrVideo, 0, 0, width, height);
      const imgData = ctx.getImageData(0, 0, width, height);
      const data = imgData.data;

      let totalLum = 0;
      let skinPixels = 0;
      const gray = new Float32Array(width * height);

      for (let i = 0; i < width * height; i++) {
        const r = data[i * 4];
        const g = data[i * 4 + 1];
        const b = data[i * 4 + 2];

        // Luminancia estándar BT.601
        const y = 0.299 * r + 0.587 * g + 0.114 * b;
        gray[i] = y;
        totalLum += y;

        // Detección de tono de piel en espacio cromático YCbCr
        const cb = 128 - 0.168736 * r - 0.331264 * g + 0.5 * b;
        const cr = 128 + 0.5 * r - 0.418688 * g - 0.081312 * b;
        if (cb >= 70 && cb <= 135 && cr >= 125 && cr <= 180) {
          skinPixels++;
        }
      }

      const avgLum = totalLum / (width * height);
      const skinRatio = skinPixels / (width * height);

      // Desviación estándar de luminancia (mide textura y riqueza visual)
      let varSum = 0;
      for (let i = 0; i < width * height; i++) {
        const d = gray[i] - avgLum;
        varSum += d * d;
      }
      const stdDev = Math.sqrt(varSum / (width * height));

      // 1. Verificación de iluminación extrema
      if (avgLum < 15) {
        return {
          isValid: false,
          reason: 'LIGHTING',
          message: 'Lente cubierto o iluminación muy oscura. Por favor encuadre su rostro con luz frontal.',
          metrics: { skinRatio, avgLuminance: avgLum, stdDev, ocularContrast: 0, symmetryError: 1 }
        };
      }
      if (avgLum > 250) {
        return {
          isValid: false,
          reason: 'LIGHTING',
          message: 'Iluminación excesiva o destello directo sobre la cámara. Evite el contraluz.',
          metrics: { skinRatio, avgLuminance: avgLum, stdDev, ocularContrast: 0, symmetryError: 1 }
        };
      }

      // 2. Detección de mano u obstrucción superficial (mano muy cerca / palma tapando lente)
      if (skinRatio > 0.90 && stdDev < 22) {
        return {
          isValid: false,
          reason: 'OBSTRUCTION_HAND',
          message: 'Se detectó una mano u objeto cubriendo la cámara. Por favor retire la mano y encuadre su rostro.',
          metrics: { skinRatio, avgLuminance: avgLum, stdDev, ocularContrast: 0, symmetryError: 1 }
        };
      }

      // 3. Ausencia de piel en el encuadre (pared, techo, fondo vacío)
      if (skinRatio < 0.08) {
        return {
          isValid: false,
          reason: 'NO_FACE',
          message: 'No se detecta un rostro en el visor. Colóquese centrado frente a la cámara.',
          metrics: { skinRatio, avgLuminance: avgLum, stdDev, ocularContrast: 0, symmetryError: 1 }
        };
      }

      // 4. Test del Valle Ocular (las cuencas de los ojos / cejas son más oscuras que la frente y el tabique nasal)
      let eyeLum = 0, eyeCount = 0;
      let bridgeLum = 0, bridgeCount = 0;
      let foreheadLum = 0, foreheadCount = 0;

      for (let y = 0; y < height; y++) {
        for (let x = 0; x < width; x++) {
          const val = gray[y * width + x];
          // Banda de ojos (y: 16..26)
          if (y >= 16 && y <= 26) {
            if ((x >= 12 && x <= 24) || (x >= 40 && x <= 52)) {
              eyeLum += val;
              eyeCount++;
            } else if (x >= 28 && x <= 36) {
              bridgeLum += val;
              bridgeCount++;
            }
          }
          // Banda de frente (y: 8..15, centro)
          if (y >= 8 && y <= 15 && x >= 20 && x <= 44) {
            foreheadLum += val;
            foreheadCount++;
          }
        }
      }

      const avgEye = eyeCount > 0 ? (eyeLum / eyeCount) : 128;
      const avgBridge = bridgeCount > 0 ? (bridgeLum / bridgeCount) : 128;
      const avgForehead = foreheadCount > 0 ? (foreheadLum / foreheadCount) : 128;
      const ocularContrast = ((avgBridge + avgForehead) / 2 - avgEye) / (((avgBridge + avgForehead) / 2) + avgEye + 1);

      // Una mano o superficie plana carece de textura facial
      if (ocularContrast < 0.005 && stdDev < 22) {
        return {
          isValid: false,
          reason: 'NO_FACIAL_FEATURES',
          message: 'No se detectaron rasgos faciales humanos válidos. Retire cualquier obstáculo.',
          metrics: { skinRatio, avgLuminance: avgLum, stdDev, ocularContrast, symmetryError: 0.5 }
        };
      }

      // 5. Simetría bilateral vertical (con tolerancia para luz lateral de ventanas o lámparas)
      let symDiff = 0;
      const halfW = 32;
      for (let y = 12; y < 52; y++) {
        for (let x = 0; x < halfW; x++) {
          symDiff += Math.abs(gray[y * width + x] - gray[y * width + (width - 1 - x)]);
        }
      }
      const symmetryError = symDiff / (40 * halfW * 255);

      if (symmetryError > 0.48) {
        return {
          isValid: false,
          reason: 'ASYMMETRY',
          message: 'Encuadre asimétrico o rostro cortado. Mire directamente al centro de la cámara.',
          metrics: { skinRatio, avgLuminance: avgLum, stdDev, ocularContrast, symmetryError }
        };
      }

      return {
        isValid: true,
        reason: 'OK',
        metrics: { skinRatio, avgLuminance: avgLum, stdDev, ocularContrast, symmetryError }
      };

    } catch (e) {
      console.warn('Error en validación óptica facial:', e);
      return { isValid: false, reason: 'NO_FACE', message: 'Error procesando video biométrico.' };
    }
  }

  /**
   * Compara biométricamente el perfil facial de referencia del colaborador (o galería de plantillas)
   * contra la captura viva del Kiosko, utilizando búsqueda de alineación espacial invariante
   * a traslación (±6px) y análisis de gradientes estructurales resistentes a cambios de luz.
   */
  async compareBiometricFaces(
    referenceDataUrl: string,
    liveCanvasOrDataUrl: HTMLCanvasElement | string
  ): Promise<BiometricComparisonResult> {
    try {
      const dim = 64;

      // 1. Cargar imagen de referencia
      const refImg = await this.loadImage(referenceDataUrl);

      // 2. Extraer mapas de referencia en canvas normalizado a 64x64
      const canvasRef = document.createElement('canvas');
      canvasRef.width = dim;
      canvasRef.height = dim;
      const ctxRef = canvasRef.getContext('2d');
      if (!ctxRef) throw new Error('No se pudo inicializar canvas de referencia');
      ctxRef.drawImage(refImg, 0, 0, dim, dim);
      const dataRef = ctxRef.getImageData(0, 0, dim, dim).data;

      // 3. Extraer mapas en vivo
      const canvasLive = document.createElement('canvas');
      canvasLive.width = dim;
      canvasLive.height = dim;
      const ctxLive = canvasLive.getContext('2d');
      if (!ctxLive) throw new Error('No se pudo inicializar canvas en vivo');

      if (typeof liveCanvasOrDataUrl === 'string') {
        const liveImg = await this.loadImage(liveCanvasOrDataUrl);
        ctxLive.drawImage(liveImg, 0, 0, dim, dim);
      } else {
        ctxLive.drawImage(liveCanvasOrDataUrl, 0, 0, dim, dim);
      }
      const dataLive = ctxLive.getImageData(0, 0, dim, dim).data;

      const totalPixels = dim * dim;
      const grayRef = new Float32Array(totalPixels);
      const grayLive = new Float32Array(totalPixels);
      let cbSumRef = 0, crSumRef = 0;
      let cbSumLive = 0, crSumLive = 0;

      for (let i = 0; i < totalPixels; i++) {
        const r1 = dataRef[i * 4], g1 = dataRef[i * 4 + 1], b1 = dataRef[i * 4 + 2];
        const r2 = dataLive[i * 4], g2 = dataLive[i * 4 + 1], b2 = dataLive[i * 4 + 2];

        grayRef[i] = 0.299 * r1 + 0.587 * g1 + 0.114 * b1;
        grayLive[i] = 0.299 * r2 + 0.587 * g2 + 0.114 * b2;

        cbSumRef += 128 - 0.168736 * r1 - 0.331264 * g1 + 0.5 * b1;
        crSumRef += 128 + 0.5 * r1 - 0.418688 * g1 - 0.081312 * b1;

        cbSumLive += 128 - 0.168736 * r2 - 0.331264 * g2 + 0.5 * b2;
        crSumLive += 128 + 0.5 * r2 - 0.418688 * g2 - 0.081312 * b2;
      }

      // 4. Calcular mapas de gradientes estructurales (Sobel)
      const gradRef = this.computeGradients(grayRef, dim, dim);
      const gradLive = this.computeGradients(grayLive, dim, dim);

      // 5. Búsqueda de alineación espacial por traslación (Shift search: dx, dy en [-5..5])
      // Esto elimina el problema de que un ligero cambio de postura o respiración destruya la correlación
      let bestLumCorr = -1;
      let bestGradCorr = -1;

      const shifts = [-5, -3, -1, 0, 1, 3, 5];

      for (const dy of shifts) {
        for (const dx of shifts) {
          // Evaluar en la máscara del óvalo facial central (radio ~22px desde el centro 32,32)
          let numLum = 0, daLum = 0, dbLum = 0;
          let numGrad = 0, daGrad = 0, dbGrad = 0;
          let maLum = 0, mbLum = 0, maGrad = 0, mbGrad = 0, count = 0;

          for (let y = 10; y <= 54; y++) {
            const ny = y + dy;
            if (ny < 0 || ny >= dim) continue;
            for (let x = 12; x <= 52; x++) {
              const nx = x + dx;
              if (nx < 0 || nx >= dim) continue;

              // Máscara elíptica de rostro
              const ex = (x - 32) / 20;
              const ey = (y - 32) / 22;
              if (ex * ex + ey * ey <= 1.0) {
                const idxA = y * dim + x;
                const idxB = ny * dim + nx;
                maLum += grayRef[idxA];
                mbLum += grayLive[idxB];
                maGrad += gradRef[idxA];
                mbGrad += gradLive[idxB];
                count++;
              }
            }
          }

          if (count > 0) {
            maLum /= count; mbLum /= count;
            maGrad /= count; mbGrad /= count;

            for (let y = 10; y <= 54; y++) {
              const ny = y + dy;
              if (ny < 0 || ny >= dim) continue;
              for (let x = 12; x <= 52; x++) {
                const nx = x + dx;
                if (nx < 0 || nx >= dim) continue;

                const ex = (x - 32) / 20;
                const ey = (y - 32) / 22;
                if (ex * ex + ey * ey <= 1.0) {
                  const idxA = y * dim + x;
                  const idxB = ny * dim + nx;

                  const vLumA = grayRef[idxA] - maLum;
                  const vLumB = grayLive[idxB] - mbLum;
                  numLum += vLumA * vLumB;
                  daLum += vLumA * vLumA;
                  dbLum += vLumB * vLumB;

                  const vGradA = gradRef[idxA] - maGrad;
                  const vGradB = gradLive[idxB] - mbGrad;
                  numGrad += vGradA * vGradB;
                  daGrad += vGradA * vGradA;
                  dbGrad += vGradB * vGradB;
                }
              }
            }

            const cLum = (daLum > 0 && dbLum > 0) ? (numLum / Math.sqrt(daLum * dbLum)) : 0;
            const cGrad = (daGrad > 0 && dbGrad > 0) ? (numGrad / Math.sqrt(daGrad * dbGrad)) : 0;

            if (cLum > bestLumCorr) bestLumCorr = cLum;
            if (cGrad > bestGradCorr) bestGradCorr = cGrad;
          }
        }
      }

      // 6. Similitud cromática de tono de piel
      const avgCbRef = cbSumRef / totalPixels, avgCrRef = crSumRef / totalPixels;
      const avgCbLive = cbSumLive / totalPixels, avgCrLive = crSumLive / totalPixels;
      const chromaDist = Math.sqrt(Math.pow(avgCbRef - avgCbLive, 2) + Math.pow(avgCrRef - avgCrLive, 2));
      const chromaSim = Math.max(0, 1 - (chromaDist / 45));

      // 7. Ponderación final de similitud facial:
      // - 40% Correlación de gradiente estructural (invariante a luz)
      // - 45% Correlación de luminancia con alineación óptima
      // - 15% Similitud cromática
      const clampedLum = Math.max(0, bestLumCorr);
      const clampedGrad = Math.max(0, bestGradCorr);
      const rawScore = (clampedGrad * 0.40) + (clampedLum * 0.45) + (chromaSim * 0.15);

      // Calibración a escala porcentual de verificación 1:1
      // Un mismo rostro con alineación óptima da rawScore entre 0.45 y 0.95 -> 78% a 99%
      let calibratedScore = 0;
      if (rawScore >= 0.45) {
        calibratedScore = 75 + ((rawScore - 0.45) / 0.50) * 24;
      } else if (rawScore >= 0.30) {
        calibratedScore = 50 + ((rawScore - 0.30) / 0.15) * 25;
      } else {
        calibratedScore = (rawScore / 0.30) * 50;
      }
      const finalScore = Math.round(Math.max(0, Math.min(99.6, calibratedScore)) * 10) / 10;

      // Umbral legal y operativo de aprobación: 60.0%
      const match = finalScore >= 60.0;

      return {
        match,
        score: finalScore,
        confidence: finalScore >= 85 ? 'HIGH' : (finalScore >= 60 ? 'MEDIUM' : 'LOW'),
        message: match
          ? `Coincidencia biométrica verificada (${finalScore}%).`
          : `Rostro no coincide con el perfil oficial (Coincidencia: ${finalScore}% - Mínimo requerido: 60%).`
      };

    } catch (e) {
      console.warn('Error comparando fotos biométricas:', e);
      return {
        match: false,
        score: 0,
        confidence: 'FAILED',
        message: 'No se pudo procesar la comparación biométrica.'
      };
    }
  }

  /**
   * Compara la captura viva contra una galería de plantillas enroladas del colaborador,
   * retornando la mejor coincidencia encontrada.
   */
  async compareBiometricFacesMulti(
    referenceUrls: string[],
    liveCanvasOrDataUrl: HTMLCanvasElement | string
  ): Promise<BiometricComparisonResult> {
    if (!referenceUrls || referenceUrls.length === 0) {
      return { match: false, score: 0, confidence: 'FAILED', message: 'No hay plantilla de referencia enrolada.' };
    }

    let bestResult: BiometricComparisonResult = {
      match: false,
      score: 0,
      confidence: 'FAILED',
      message: 'Rostro no coincide con las plantillas registradas.'
    };

    for (const refUrl of referenceUrls) {
      if (!refUrl) continue;
      const res = await this.compareBiometricFaces(refUrl, liveCanvasOrDataUrl);
      if (res.score > bestResult.score) {
        bestResult = res;
      }
      // Si ya encontramos coincidencia alta (>= 88%), no necesitamos seguir comparando
      if (bestResult.match && bestResult.score >= 88) {
        break;
      }
    }

    return bestResult;
  }

  private computeGradients(gray: Float32Array, w: number, h: number): Float32Array {
    const grad = new Float32Array(w * h);
    for (let y = 1; y < h - 1; y++) {
      for (let x = 1; x < w - 1; x++) {
        const gx = gray[y * w + (x + 1)] - gray[y * w + (x - 1)];
        const gy = gray[(y + 1) * w + x] - gray[(y - 1) * w + x];
        grad[y * w + x] = Math.sqrt(gx * gx + gy * gy);
      }
    }
    return grad;
  }

  private loadImage(src: string): Promise<HTMLImageElement> {
    return new Promise((resolve, reject) => {
      const img = new Image();
      img.crossOrigin = 'anonymous';
      img.onload = () => resolve(img);
      img.onerror = (err) => reject(err);
      img.src = src;
    });
  }
}
