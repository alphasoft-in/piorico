import { Injectable } from '@angular/core';
import Swal, { SweetAlertIcon, SweetAlertOptions } from 'sweetalert2';

@Injectable({
  providedIn: 'root'
})
export class AlertService {
  private toastHandler: ((msg: string, type: 'success' | 'info' | 'warning' | 'error') => void) | null = null;

  setToastHandler(handler: (msg: string, type: 'success' | 'info' | 'warning' | 'error') => void): void {
    this.toastHandler = handler;
  }

  /**
   * Muestra un toast unificado y centrado en la aplicación
   */
  toast(message: string, icon: SweetAlertIcon = 'success'): void {
    const type: 'success' | 'info' | 'warning' | 'error' =
      icon === 'error' ? 'error' : icon === 'warning' ? 'warning' : icon === 'info' ? 'info' : 'success';
    if (this.toastHandler) {
      this.toastHandler(message, type);
    }
  }

  /**
   * Alerta de Éxito modal prominente
   */
  success(title: string, message?: string): Promise<any> {
    return Swal.fire({
      icon: 'success',
      title,
      text: message,
      confirmButtonText: 'Aceptar',
      confirmButtonColor: '#2563eb', // blue-600
      customClass: {
        popup: 'rounded-3xl p-6 shadow-2xl border border-slate-100 font-sans text-center',
        title: 'text-base sm:text-lg font-bold text-slate-800 text-center',
        htmlContainer: 'text-xs text-slate-600 text-center',
        confirmButton: 'px-5 py-2.5 rounded-xl font-semibold text-xs tracking-wide shadow-md transition hover:opacity-95'
      }
    });
  }

  /**
   * Alerta de Error modal destacada para evitar confusiones
   */
  error(title: string, message?: string): Promise<any> {
    return Swal.fire({
      icon: 'error',
      title,
      text: message,
      confirmButtonText: 'Entendido',
      confirmButtonColor: '#e11d48', // rose-600
      customClass: {
        popup: 'rounded-3xl p-6 shadow-2xl border border-rose-100 font-sans text-center',
        title: 'text-base sm:text-lg font-bold text-rose-950 text-center',
        htmlContainer: 'text-xs text-slate-600 text-center',
        confirmButton: 'px-5 py-2.5 rounded-xl font-semibold text-xs tracking-wide shadow-md transition hover:opacity-95'
      }
    });
  }

  /**
   * Alerta de Advertencia modal
   */
  warning(title: string, message?: string): Promise<any> {
    return Swal.fire({
      icon: 'warning',
      title,
      text: message,
      confirmButtonText: 'De acuerdo',
      confirmButtonColor: '#f59e0b', // amber-500
      customClass: {
        popup: 'rounded-3xl p-6 shadow-2xl border border-amber-100 font-sans text-center',
        title: 'text-base sm:text-lg font-bold text-amber-950 text-center',
        htmlContainer: 'text-xs text-slate-600 text-center',
        confirmButton: 'px-5 py-2.5 rounded-xl font-semibold text-xs tracking-wide shadow-md transition hover:opacity-95'
      }
    });
  }

  /**
   * Alerta de Información modal
   */
  info(title: string, message?: string): Promise<any> {
    return Swal.fire({
      icon: 'info',
      title,
      text: message,
      confirmButtonText: 'Aceptar',
      confirmButtonColor: '#0284c7', // sky-600
      customClass: {
        popup: 'rounded-3xl p-6 shadow-2xl border border-sky-100 font-sans text-center',
        title: 'text-base sm:text-lg font-bold text-sky-950 text-center',
        htmlContainer: 'text-xs text-slate-600 text-center',
        confirmButton: 'px-5 py-2.5 rounded-xl font-semibold text-xs tracking-wide shadow-md transition hover:opacity-95'
      }
    });
  }

  /**
   * Diálogo modal de confirmación interactivo (reemplaza confirm() nativo del navegador)
   */
  async confirm(options: {
    title: string;
    text?: string;
    confirmButtonText?: string;
    cancelButtonText?: string;
    icon?: SweetAlertIcon;
    isDestructive?: boolean;
  }): Promise<boolean> {
    const isDestructive = options.isDestructive !== false;
    const result = await Swal.fire({
      title: options.title,
      text: options.text,
      icon: options.icon || (isDestructive ? 'warning' : 'question'),
      showCancelButton: true,
      confirmButtonText: options.confirmButtonText || (isDestructive ? 'Sí, proceder' : 'Confirmar'),
      cancelButtonText: options.cancelButtonText || 'Cancelar',
      confirmButtonColor: isDestructive ? '#e11d48' : '#2563eb',
      cancelButtonColor: '#64748b',
      reverseButtons: true,
      customClass: {
        popup: 'rounded-3xl p-6 shadow-2xl border border-slate-100 font-sans text-center',
        title: 'text-base font-bold text-slate-800 text-center',
        htmlContainer: 'text-xs text-slate-600 text-center',
        confirmButton: 'px-5 py-2.5 rounded-xl font-semibold text-xs tracking-wide shadow-md transition hover:opacity-95',
        cancelButton: 'px-5 py-2.5 rounded-xl font-semibold text-xs tracking-wide bg-slate-100 text-slate-700 hover:bg-slate-200 transition'
      }
    });

    return !!result.isConfirmed;
  }

  /**
   * Acceso directo al motor Swal completo para configuraciones avanzadas
   */
  fire(options: SweetAlertOptions): Promise<any> {
    return Swal.fire(options);
  }
}
