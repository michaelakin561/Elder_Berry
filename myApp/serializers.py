from rest_framework import serializers
from .models import Website, ScanReport, Vulnerability, Scan

class VulnerabilitySerializer(serializers.ModelSerializer):
    class Meta:
        model = Vulnerability
        fields = '__all__'

class ScanSerializer(serializers.ModelSerializer):
    class Meta:
        model = Scan
        fields = '__all__'

class ScanReportSerializer(serializers.ModelSerializer):
    vulnerabilities = VulnerabilitySerializer(many=True, read_only=True)

    class Meta:
        model = ScanReport
        fields = '__all__'

class WebsiteSerializer(serializers.ModelSerializer):
    scan_reports = ScanReportSerializer(many=True, read_only=True)

    class Meta:
        model = Website
        fields = '__all__'
