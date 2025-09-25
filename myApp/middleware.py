"""
from django.http import HttpResponseForbidden
from django.conf import settings
import logging

logger = logging.getLogger(__name__)

class SecurityMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        # Add security headers
        response = self.get_response(request)
        
        # Prevent clickjacking
        response['X-Frame-Options'] = 'DENY'
        
        # Prevent MIME type sniffing
        response['X-Content-Type-Options'] = 'nosniff'
        
        # XSS Protection
        response['X-XSS-Protection'] = '1; mode=block'
        
        # Content Security Policy
        response['Content-Security-Policy'] = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline';"
        
        return response

class RateLimitMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response
        self.scan_requests = {}

    def __call__(self, request):
        # Simple rate limiting for scan requests
        if '/api/scan/' in request.path:
            client_ip = self.get_client_ip(request)
            current_time = time.time()
            
            if client_ip in self.scan_requests:
                if current_time - self.scan_requests[client_ip] < 60:  # 1 minute cooldown
                    logger.warning(f'Rate limit exceeded for IP: {client_ip}')
                    return HttpResponseForbidden('Rate limit exceeded. Please wait before starting another scan.')
            
            self.scan_requests[client_ip] = current_time

        return self.get_response(request)

    def get_client_ip(self, request):
        x_forwarded_for = request.META.get('HTTP_X_FORWARDED_FOR')
        if x_forwarded_for:
            ip = x_forwarded_for.split(',')[0]
        else:
            ip = request.META.get('REMOTE_ADDR')
        return ip
"""