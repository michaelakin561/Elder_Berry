# myApp/admin.py

from django.contrib import admin
from .models import Website, Scan, ScanReport, Vulnerability

@admin.register(Website)
class WebsiteAdmin(admin.ModelAdmin):
    list_display = ('name', 'url', 'user', 'date_added')
    list_filter = ('date_added', 'user')
    search_fields = ('name', 'url')
    readonly_fields = ('date_added',)

@admin.register(Scan)
class ScanAdmin(admin.ModelAdmin):
    list_display = ('target_url', 'status', 'created_at')
    list_filter = ('status', 'created_at')
    search_fields = ('target_url',)
    readonly_fields = ('created_at',)

@admin.register(ScanReport)
class ScanReportAdmin(admin.ModelAdmin):
    list_display = ('website', 'alert', 'risk', 'confidence', 'scanner_type', 'scan_date')
    list_filter = ('risk', 'confidence', 'scanner_type', 'scan_date')
    search_fields = ('alert', 'website__name', 'website__url')
    readonly_fields = ('scan_date',)  # Changed from 'timestamp' to 'scan_date'
    
    fieldsets = (
        ('Basic Information', {
            'fields': ('website', 'alert', 'risk', 'confidence', 'scanner_type')
        }),
        ('Details', {
            'fields': ('description', 'solution', 'reference', 'summary')
        }),
        ('Issue Counts', {
            'fields': ('critical_issues', 'high_issues', 'medium_issues', 'low_issues')
        }),
        ('Timestamps', {
            'fields': ('scan_date',),
            'classes': ('collapse',)
        }),
    )

@admin.register(Vulnerability)
class VulnerabilityAdmin(admin.ModelAdmin):
    list_display = ('title', 'severity', 'affected_url', 'report', 'created_at')
    list_filter = ('severity', 'created_at')
    search_fields = ('title', 'affected_url', 'report__website__name')
    readonly_fields = ('created_at',)