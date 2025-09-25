from django.db import models
from django.contrib.auth.models import User

class Website(models.Model):
    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name='websites')
    url = models.URLField(unique=True)
    name = models.CharField(max_length=100)
    date_added = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return self.name
    
class Scan(models.Model):
    target_url = models.URLField()
    status = models.CharField(max_length=20, default='pending')
    result=models.TextField(blank=True, null=True)
    created_at = models.DateTimeField(auto_now_add=True)
    def __str__(self):
        return self.target_url
    


class ScanReport(models.Model):
    website = models.ForeignKey('Website', on_delete=models.CASCADE, related_name='scan_reports')
    alert = models.CharField(max_length=255)
    risk = models.CharField(max_length=50, choices=[
        ('Critical', 'Critical'),
        ('High', 'High'),
        ('Medium', 'Medium'),
        ('Low', 'Low'),
        ('Info', 'Info'),
    ])
    confidence = models.CharField(max_length=50, choices=[
        ('High', 'High'),
        ('Medium', 'Medium'),
        ('Low', 'Low'),
    ])
    description = models.TextField(blank=True)
    solution = models.TextField(blank=True)
    reference = models.TextField(blank=True, null=True)  # <- FIXED
    summary = models.TextField(blank=True)
    scan_date = models.DateTimeField(auto_now_add=True)

    # Count fields for summary reports
    critical_issues = models.IntegerField(default=0)
    high_issues = models.IntegerField(default=0)
    medium_issues = models.IntegerField(default=0)
    low_issues = models.IntegerField(default=0)

    # Scanner type to distinguish between different scanners
    scanner_type = models.CharField(max_length=50, default='nikto')

    def __str__(self):
        return f"{self.website.url} - {self.alert} ({self.scan_date})"
    
class Vulnerability(models.Model):
    report = models.ForeignKey(ScanReport, on_delete=models.CASCADE, related_name='vulnerabilities')
    title = models.CharField(max_length=255)
    description = models.TextField()
    severity = models.CharField(max_length=50, choices=[
        ('Critical', 'Critical'),
        ('High', 'High'),
        ('Medium', 'Medium'),
        ('Low', 'Low'),
    ])
    affected_url = models.URLField()
    created_at = models.DateTimeField(auto_now_add=True)
    
    def __str__(self):
        return f"{self.title} - {self.severity}"


class ScanTask(models.Model):
    website = models.ForeignKey(Website, on_delete=models.CASCADE)
    status = models.CharField(max_length=20, default='pending')  # pending, running, completed, failed
    result = models.TextField(blank=True, null=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
