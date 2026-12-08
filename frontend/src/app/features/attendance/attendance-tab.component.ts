import { Component, input } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import type { App } from '../../app';

@Component({
  selector: 'app-attendance-tab',
  standalone: true,
  imports: [CommonModule, FormsModule],
  templateUrl: './attendance-tab.component.html',
})
export class AttendanceTabComponent {
  host = input.required<App>();
}
