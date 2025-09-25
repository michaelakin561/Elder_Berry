from django.shortcuts import render, redirect, get_object_or_404
from django.contrib.auth.decorators import login_required
from django.contrib.auth import authenticate, login
from django.contrib.auth.forms import AuthenticationForm
from django.http import JsonResponse
from rest_framework import viewsets, status
from rest_framework.response import Response
from rest_framework.decorators import action, api_view
from django.views.decorators.csrf import csrf_exempt
from .models import Website, ScanReport, Vulnerability, Scan
from .forms import WebsiteForm
from .serializers import WebsiteSerializer, ScanReportSerializer, VulnerabilitySerializer, ScanSerializer
from django.utils import timezone
from django.db import transaction
import subprocess
import json
import os
import tempfile
import logging
import threading 
import time
from datetime import datetime, timedelta

# Configure logging
logger = logging.getLogger(__name__)

# Import settings
from django.conf import settings

# Get Nikto configuration from settings
NIKTO_CONFIG = getattr(settings, 'NIKTO_CONFIG', {
    'NIKTO_PATH': '/usr/bin/nikto',
    'TIMEOUT': 600,  # Reduced to 10 minutes
    'MAX_PLUGINS': 50
})

# Global dictionary to track running scans
RUNNING_SCANS = {}

class ScanManager:
    """Centralized scan management"""
    
    @staticmethod
    def is_scan_running(website_id):
        """Check if a scan is currently running for this website"""
        scan_info = RUNNING_SCANS.get(website_id, {})
        if scan_info.get('status') == 'running':
            # Check if scan is still actually running (timeout check)
            start_time = scan_info.get('start_time', 0)
            if time.time() - start_time > NIKTO_CONFIG['TIMEOUT'] + 60:  # Add 1 minute buffer
                # Scan has timed out, mark as completed
                RUNNING_SCANS[website_id]['status'] = 'timeout'
                return False
            return True
        return False
    
    @staticmethod
    def get_scan_status(website_id):
        """Get current scan status"""
        scan_info = RUNNING_SCANS.get(website_id, {})
        if scan_info.get('status') == 'running' and 'start_time' in scan_info:
            scan_info['duration'] = round(time.time() - scan_info['start_time'], 2)
        return scan_info
    
    @staticmethod
    def set_scan_status(website_id, status, **kwargs):
        """Update scan status"""
        if website_id not in RUNNING_SCANS:
            RUNNING_SCANS[website_id] = {}
        RUNNING_SCANS[website_id].update({'status': status, **kwargs})
        logger.info(f"Scan status updated for website {website_id}: {status}")

class WebsiteViewSet(viewsets.ModelViewSet):
    queryset = Website.objects.all().order_by('-date_added')
    serializer_class = WebsiteSerializer

    @action(detail=True, methods=['get'])
    def scan_reports(self, request, pk=None):
        website = self.get_object()
        reports = website.scan_reports.all().order_by('-scan_date')
        serializer = ScanReportSerializer(reports, many=True)
        return Response(serializer.data)

def parse_nikto_output(output_text):
    """
    Enhanced Nikto output parser with better vulnerability detection
    """
    vulnerabilities = []
    lines = output_text.split('\n')
    
    for line in lines:
        line = line.strip()
        if not line:
            continue
            
        # Skip header and separator lines
        if (line.startswith('-') or line.startswith('=') or 
            'Nikto' in line or 'Target IP:' in line or 'Target Hostname:' in line or
            'Start Time:' in line or 'End Time:' in line):
            continue
            
        # Look for vulnerability indicators
        vuln_indicators = [
            'OSVDB', 'CVE', 'vulnerable', 'security', 'XSS', 'SQL', 'injection',
            'admin', 'login', 'password', 'directory', 'file', 'disclosure',
            'error', 'version', 'backup', 'config', 'default'
        ]
        
        if line.startswith('+ ') or any(indicator.lower() in line.lower() for indicator in vuln_indicators):
            # Clean the line
            clean_line = line.lstrip('+ ').strip()
            if not clean_line:
                continue
                
            # Determine severity based on keywords
            severity = determine_risk_level(clean_line.lower())
            
            # Extract URL if present
            url_part = ''
            if 'http' in clean_line:
                parts = clean_line.split()
                for part in parts:
                    if part.startswith('http'):
                        url_part = part.split(' ')[0]  # Take only the URL part
                        break
            
            # Create vulnerability entry
            alert = clean_line[:100] + '...' if len(clean_line) > 100 else clean_line
            
            vulnerabilities.append({
                'alert': alert,
                'description': clean_line,
                'risk': severity,
                'confidence': 'Medium',
                'solution': get_solution_for_vulnerability(clean_line),
                'reference': 'Nikto Security Scanner',
                'url': url_part
            })
    
    logger.info(f"Parsed {len(vulnerabilities)} vulnerabilities from Nikto output")
    return vulnerabilities

def determine_risk_level(description_lower):
    """Determine risk level based on description keywords"""
    critical_keywords = ['sql injection', 'xss', 'remote code execution', 'arbitrary file', 'command injection']
    high_keywords = ['admin', 'login', 'password', 'authentication', 'directory traversal', 'file inclusion']
    medium_keywords = ['disclosure', 'information', 'error', 'version', 'backup', 'config']
    
    if any(keyword in description_lower for keyword in critical_keywords):
        return 'Critical'
    elif any(keyword in description_lower for keyword in high_keywords):
        return 'High'
    elif any(keyword in description_lower for keyword in medium_keywords):
        return 'Medium'
    else:
        return 'Low'

def get_solution_for_vulnerability(description):
    """Provide appropriate solution based on vulnerability type"""
    description_lower = description.lower()
    
    if 'admin' in description_lower or 'login' in description_lower:
        return 'Secure admin interfaces and implement proper authentication controls'
    elif 'directory' in description_lower or 'file' in description_lower:
        return 'Restrict directory listings and secure file permissions'
    elif 'version' in description_lower or 'disclosure' in description_lower:
        return 'Update software versions and disable version disclosure'
    elif 'backup' in description_lower or 'config' in description_lower:
        return 'Remove backup files and secure configuration files'
    else:
        return 'Review and remediate the identified security issue'

def run_nikto_scan_background(website_id):
    """
    Enhanced background Nikto scan with better error handling and status tracking
    """
    try:
        # Set initial scan status
        ScanManager.set_scan_status(website_id, 'running', start_time=time.time())
        
        logger.info(f"Starting background Nikto scan for website ID: {website_id}")
        website = Website.objects.get(id=website_id)
        target_url = website.url

        # Create scan record
        scan = Scan.objects.create(
            target_url=target_url,
            status='running'
        )

        if not os.path.exists(NIKTO_CONFIG['NIKTO_PATH']):
            error_msg = f"Nikto not found at {NIKTO_CONFIG['NIKTO_PATH']}"
            logger.error(error_msg)
            scan.status = 'error'
            scan.result = error_msg
            scan.save()
            ScanManager.set_scan_status(website_id, 'error', error=error_msg)
            return

        # Create temporary file for output
        with tempfile.NamedTemporaryFile(mode='w+', suffix='.txt', delete=False) as temp_file:
            temp_output_file = temp_file.name

        try:
            # Optimized Nikto command
            nikto_cmd = [
                NIKTO_CONFIG['NIKTO_PATH'],
                '-h', target_url,
                '-o', temp_output_file,
                '-Format', 'txt',
                '-timeout', '15',  # Individual request timeout
                '-maxtime', str(NIKTO_CONFIG['TIMEOUT']),
                '-Tuning', '1,2,3,4,5',  # Focus on common vulnerabilities
                '-nointeractive'  # Non-interactive mode
            ]

            logger.info(f"Running Nikto command: {' '.join(nikto_cmd)}")

            # Run Nikto with timeout
            process = subprocess.run(
                nikto_cmd,
                capture_output=True,
                text=True,
                timeout=NIKTO_CONFIG['TIMEOUT'] + 30  # Add buffer time
            )
            
            logger.info(f"Nikto return code: {process.returncode}")

            # Read scan output
            scan_output = ""
            if os.path.exists(temp_output_file):
                try:
                    with open(temp_output_file, 'r', encoding='utf-8', errors='ignore') as f:
                        scan_output = f.read()
                        logger.info(f"Nikto output read successfully (length={len(scan_output)} chars)")
                except Exception as read_err:
                    logger.error(f"Error reading temp output file: {read_err}")

            # Also capture stdout if available
            if process.stdout:
                scan_output += "\n" + process.stdout

            # Update scan record with results
            scan.result = scan_output
            scan.status = 'completed'
            scan.save()

            # Parse vulnerabilities
            try:
                vulnerabilities = parse_nikto_output(scan_output)
                logger.info(f"Parsed {len(vulnerabilities)} vulnerabilities from Nikto output")
            except Exception as parse_err:
                logger.error(f"Error parsing Nikto output: {parse_err}")
                vulnerabilities = []

            # Save results to database
            save_scan_results(website, vulnerabilities, target_url)
            
            # Update scan status
            ScanManager.set_scan_status(
                website_id, 
                'completed', 
                end_time=time.time(),
                vulnerabilities_found=len(vulnerabilities),
                scan_id=scan.id
            )

        except subprocess.TimeoutExpired:
            error_msg = f"Nikto scan timed out after {NIKTO_CONFIG['TIMEOUT']} seconds"
            logger.error(error_msg)
            scan.status = 'timeout'
            scan.result = error_msg
            scan.save()
            ScanManager.set_scan_status(website_id, 'timeout', error=error_msg)

        except Exception as scan_err:
            error_msg = f"Error during Nikto scan: {str(scan_err)}"
            logger.error(error_msg)
            scan.status = 'error'
            scan.result = error_msg
            scan.save()
            ScanManager.set_scan_status(website_id, 'error', error=error_msg)

        finally:
            # Clean up temporary file
            if os.path.exists(temp_output_file):
                try:
                    os.unlink(temp_output_file)
                    logger.info(f"Temporary output file deleted: {temp_output_file}")
                except Exception as cleanup_err:
                    logger.warning(f"Could not delete temp file: {cleanup_err}")

    except Website.DoesNotExist:
        error_msg = f"Website with ID {website_id} not found"
        logger.error(error_msg)
        ScanManager.set_scan_status(website_id, 'error', error=error_msg)
    except Exception as e:
        error_msg = f"Critical error in background scan: {str(e)}"
        logger.error(error_msg)
        ScanManager.set_scan_status(website_id, 'error', error=error_msg)

def save_scan_results(website, vulnerabilities, target_url):
    """Save scan results to database with proper transaction handling"""
    try:
        with transaction.atomic():
            # Count vulnerabilities by risk level
            risk_counts = {'Critical': 0, 'High': 0, 'Medium': 0, 'Low': 0, 'Info': 0}
            for vuln in vulnerabilities:
                risk_level = vuln.get('risk', 'Low')
                risk_counts[risk_level] += 1

            # Determine overall risk level
            overall_risk = 'Info'
            if risk_counts['Critical'] > 0:
                overall_risk = 'Critical'
            elif risk_counts['High'] > 0:
                overall_risk = 'High'
            elif risk_counts['Medium'] > 0:
                overall_risk = 'Medium'
            elif risk_counts['Low'] > 0:
                overall_risk = 'Low'

            # Create main scan report
            main_report = ScanReport.objects.create(
                website=website,
                alert=f"Nikto Scan Summary - {len(vulnerabilities)} issues found",
                risk=overall_risk,
                confidence="High",
                description=f"Automated Nikto vulnerability scan completed for {target_url}",
                summary=f"Critical: {risk_counts['Critical']}, High: {risk_counts['High']}, Medium: {risk_counts['Medium']}, Low: {risk_counts['Low']}, Info: {risk_counts['Info']}",
                critical_issues=risk_counts['Critical'],
                high_issues=risk_counts['High'],
                medium_issues=risk_counts['Medium'],
                low_issues=risk_counts['Low'],
                scanner_type='nikto'
            )
            logger.info(f"Main scan report created (ID={main_report.id})")

            # Create individual vulnerability reports
            for vuln in vulnerabilities:
                risk_level = vuln.get('risk', 'Low')

                scan_report = ScanReport.objects.create(
                    website=website,
                    alert=vuln.get('alert', 'Unknown Alert'),
                    risk=risk_level,
                    confidence=vuln.get('confidence', 'Medium'),
                    description=vuln.get('description', ''),
                    solution=vuln.get('solution', ''),
                    reference=vuln.get('reference', ''),
                    scanner_type='nikto'
                )

                Vulnerability.objects.create(
                    report=scan_report,
                    title=vuln.get('alert', 'Unknown Vulnerability'),
                    description=vuln.get('description', ''),
                    severity=risk_level,
                    affected_url=vuln.get('url', target_url)
                )

            logger.info(f"Saved {len(vulnerabilities)} vulnerability reports to database")

    except Exception as db_err:
        logger.error(f"Error saving scan results to database: {db_err}")
        raise

@csrf_exempt
@api_view(['POST'])
def trigger_scan(request, website_id):
    """Enhanced scan trigger with duplicate scan prevention"""
    logger.info(f"trigger_scan called for website_id: {website_id}")

    try:
        website = Website.objects.get(id=website_id)
    except Website.DoesNotExist:
        logger.error(f"Website {website_id} not found.")
        return Response({'error': 'Website not found'}, status=404)

    # Check if scan is already running
    if ScanManager.is_scan_running(website_id):
        logger.warning(f"Scan already running for website {website_id}")
        return Response({
            'error': 'Scan is already in progress for this website'
        }, status=409)

    # Start background thread
    thread = threading.Thread(
        target=run_nikto_scan_background, 
        args=(website_id,),
        daemon=True,
        name=f"nikto-scan-{website_id}"
    )
    thread.start()

    logger.info(f"Background thread started for website: {website.url}")

    return Response({
        'message': f'Scan started for {website.url}. Monitor progress using the status endpoint.',
        'status': 'started'
    }, status=202)

@api_view(['GET'])
def scan_status(request, website_id):
    """Enhanced scan status with detailed information"""
    try:
        website = Website.objects.get(id=website_id)
        
        # Get current scan status from ScanManager
        current_status = ScanManager.get_scan_status(website_id)
        
        if current_status:
            # Return current scan status
            response_data = current_status.copy()
            response_data['website_url'] = website.url
            return Response(response_data)
        
        # If no current scan, check for latest completed scan
        latest_report = website.scan_reports.order_by('-scan_date').first()
        if latest_report:
            return Response({
                'status': 'completed',
                'website_url': website.url,
                'last_scan': latest_report.scan_date.isoformat(),
                'summary': {
                    'critical': latest_report.critical_issues,
                    'high': latest_report.high_issues,
                    'medium': latest_report.medium_issues,
                    'low': latest_report.low_issues,
                }
            })
        else:
            return Response({
                'status': 'not_started',
                'website_url': website.url,
                'message': 'No scans have been run for this website'
            })
            
    except Website.DoesNotExist:
        return Response({'status': 'error', 'message': 'Website not found'}, status=404)

class ScanViewSet(viewsets.ModelViewSet):
    queryset = Scan.objects.all().order_by('-created_at')
    serializer_class = ScanSerializer 

    @action(detail=True, methods=['post'])
    def run(self, request, pk=None):
        scan = self.get_object()
        scan.status = 'running'
        scan.save()
        return Response({'message': f'Scan {scan.id} started'}, status=status.HTTP_200_OK)

class ScanReportViewSet(viewsets.ModelViewSet):
    queryset = ScanReport.objects.all().order_by('-scan_date')
    serializer_class = ScanReportSerializer

class VulnerabilityViewSet(viewsets.ModelViewSet):
    queryset = Vulnerability.objects.all().order_by('-created_at')
    serializer_class = VulnerabilitySerializer

@login_required
def index(request):
    return render(request, 'myApp/index.html')

def website_list(request):
    websites = Website.objects.all().prefetch_related('scan_reports')
    return render(request, 'myApp/website_list.html', {'websites': websites})

@csrf_exempt
def custom_login(request):
    if request.method == 'POST':
        form = AuthenticationForm(request, data=request.POST)
        if form.is_valid():
            username = form.cleaned_data.get('username')
            password = form.cleaned_data.get('password')
            user = authenticate(username=username, password=password)
            if user is not None:
                login(request, user)
                next_url = request.GET.get('next', '/websites/')
                return redirect(next_url)
    else:
        form = AuthenticationForm()
    
    return render(request, 'registration/login.html', {'form': form})

@api_view(['POST'])
def api_login(request):
    username = request.data.get('username')
    password = request.data.get('password')
    user = authenticate(request, username=username, password=password)
    if user is not None:
        login(request, user)
        return Response({'message': 'Login successful'}, status=200)
    return Response({'error': 'Invalid credentials'}, status=401)

@login_required
def add_website(request):
    if request.method == 'POST':
        form = WebsiteForm(request.POST)
        if form.is_valid():
            website = form.save(commit=False)
            website.user = request.user
            website.save()
            return redirect('website_list')
    else:
        form = WebsiteForm()
    return render(request, 'myApp/add_website.html', {'form': form})

def scan_reports(request, website_id):
    website = get_object_or_404(Website, pk=website_id)
    reports = website.scan_reports.all().order_by('-scan_date')
    return render(request, 'myApp/scan_report_detail.html', 
                  {'website': website, 'reports': reports})