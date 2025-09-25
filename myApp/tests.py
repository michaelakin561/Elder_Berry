
"""
from django.test import TestCase, Client
from django.contrib.auth.models import User
from django.urls import reverse
from .models import Website, ScanReport, Vulnerability
import json

class VulnerabilityScannerTestCase(TestCase):
    def setUp(self):
        self.client = Client()
        self.user = User.objects.create_user(
            username='testuser',
            password='testpass123'
        )
        self.website = Website.objects.create(
            user=self.user,
            name='Test Site',
            url='https://example.com'
        )

    def test_website_creation(self):
        self.assertEqual(self.website.name, 'Test Site')
        self.assertEqual(self.website.url, 'https://example.com')
        self.assertEqual(str(self.website), 'Test Site')

    def test_website_list_view(self):
        response = self.client.get(reverse('website_list'))
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'Test Site')

    def test_add_website_view(self):
        self.client.login(username='testuser', password='testpass123')
        response = self.client.post(reverse('add_website'), {
            'name': 'New Test Site',
            'url': 'https://newtest.com'
        })
        self.assertEqual(response.status_code, 302)  # Redirect after successful creation
        self.assertTrue(Website.objects.filter(name='New Test Site').exists())

    def test_scan_report_creation(self):
        report = ScanReport.objects.create(
            website=self.website,
            alert='Test Alert',
            risk='High',
            confidence='High',
            description='Test description'
        )
        self.assertEqual(str(report), 'Test Site - Test Alert (High)')

    def test_vulnerability_creation(self):
        report = ScanReport.objects.create(
            website=self.website,
            alert='Test Alert',
            risk='High'
        )
        vuln = Vulnerability.objects.create(
            report=report,
            title='SQL Injection',
            description='SQL injection vulnerability found',
            severity='High',
            affected_url='https://example.com/login'
        )
        self.assertEqual(str(vuln), 'High - SQL Injection')
"""
# Create your tests here.
