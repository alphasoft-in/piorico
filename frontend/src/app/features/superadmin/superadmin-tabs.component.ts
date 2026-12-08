import { Component, input } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import type { App } from '../../app';

@Component({
  selector: 'app-superadmin-tabs',
  standalone: true,
  imports: [CommonModule, FormsModule],
  templateUrl: './superadmin-tabs.component.html',
})
export class SuperadminTabsComponent {
  host = input.required<App>();
}
