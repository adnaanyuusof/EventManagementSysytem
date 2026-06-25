from django.contrib import admin

from .models import BudgetItem, Event, Guest, Invoice, TaskItem, VendorAssignment

admin.site.register(Event)
admin.site.register(TaskItem)
admin.site.register(BudgetItem)
admin.site.register(VendorAssignment)
admin.site.register(Invoice)
admin.site.register(Guest)
