import { Injectable, inject } from '@angular/core';
import { HttpClient, HttpHeaders } from '@angular/common/http';
import { Observable, catchError, of } from 'rxjs';
import { AuthService, getApiBaseUrl } from './auth.service';

export interface Tenant {
  id: string;
  ruc: string;
  businessName: string;
  tradeName?: string;
  plan: string;
  status: string;
  maxEmployees: number;
  usersCount?: number;
  contactEmail?: string;
  contactPhone?: string;
  address?: string;
  ubigeo?: string;
  subdomain?: string;
  customDomain?: string;
  domainStatus?: string;
  createdAt: string;
}

export interface SaaSMetrics {
  totalTenants: number;
  activeTenants: number;
  totalUsers: number;
  plansDistribution: { plan: string; count: number }[];
  systemHealth: string;
  platformVersion: string;
}

export const FALLBACK_TENANTS: Tenant[] = [];

export const FALLBACK_METRICS: SaaSMetrics = {
  totalTenants: 0,
  activeTenants: 0,
  totalUsers: 0,
  plansDistribution: [],
  systemHealth: 'OPERATIONAL',
  platformVersion: '1.0.0-PE',
};

@Injectable({
  providedIn: 'root',
})
export class TenantsService {
  private http = inject(HttpClient);
  private auth = inject(AuthService);
  private apiUrl = `${getApiBaseUrl()}/superadmin`;

  private getHeaders(): HttpHeaders {
    const token = this.auth.token();
    const headers: Record<string, string> = {};
    if (token) headers['Authorization'] = `Bearer ${token}`;
    return new HttpHeaders(headers);
  }

  getMetrics(): Observable<{ success: boolean; data: SaaSMetrics }> {
    return this.http.get<{ success: boolean; data: SaaSMetrics }>(`${this.apiUrl}/metrics`, {
      headers: this.getHeaders(),
    });
  }

  getTenants(): Observable<{ success: boolean; data: Tenant[] }> {
    return this.http.get<{ success: boolean; data: Tenant[] }>(`${this.apiUrl}/tenants`, {
      headers: this.getHeaders(),
    });
  }

  createTenant(data: {
    ruc: string;
    businessName: string;
    tradeName?: string;
    plan: string;
    maxEmployees: number;
    contactEmail?: string;
    contactPhone?: string;
    address?: string;
    ubigeo?: string;
  }): Observable<{ success: boolean; message: string; data: Tenant }> {
    return this.http.post<{ success: boolean; message: string; data: Tenant }>(
      `${this.apiUrl}/tenants`,
      data,
      { headers: this.getHeaders() }
    );
  }

  updateTenantStatus(id: string, status: string): Observable<{ success: boolean; data: Tenant }> {
    return this.http.patch<{ success: boolean; data: Tenant }>(
      `${this.apiUrl}/tenants/${id}/status`,
      { status },
      { headers: this.getHeaders() }
    );
  }

  migrateTenantPlan(
    id: string,
    plan: string,
    reason?: string,
    customMaxEmployees?: number
  ): Observable<{ success: boolean; message: string; data: Tenant; warning?: string }> {
    return this.http.patch<{ success: boolean; message: string; data: Tenant; warning?: string }>(
      `${this.apiUrl}/tenants/${id}/plan`,
      { plan, reason, customMaxEmployees },
      { headers: this.getHeaders() }
    );
  }

  updateTenantDomain(
    id: string,
    subdomain: string,
    customDomain?: string | null,
    domainStatus?: string
  ): Observable<{ success: boolean; message: string; data: Tenant }> {
    return this.http.patch<{ success: boolean; message: string; data: Tenant }>(
      `${this.apiUrl}/tenants/${id}/domain`,
      { subdomain, customDomain, domainStatus },
      { headers: this.getHeaders() }
    );
  }

  resolveTenantByDomain(identifier: string): Observable<{ success: boolean; data: any }> {
    return this.http.get<{ success: boolean; data: any }>(
      `${getApiBaseUrl()}/tenant/resolve/${identifier}`
    );
  }
}
