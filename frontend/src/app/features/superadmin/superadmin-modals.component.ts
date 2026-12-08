import { Component, input } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import type { App } from '../../app';

@Component({
  selector: 'app-superadmin-modals',
  standalone: true,
  imports: [CommonModule, FormsModule],
  templateUrl: './superadmin-modals.component.html',
})
export class SuperadminModalsComponent {
  host = input.required<App>();
}
