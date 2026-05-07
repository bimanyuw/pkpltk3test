from django.http import HttpResponse
from django.shortcuts import render


def dashboard(request):
    return render(request, 'dashboard.html')


def blank_page(request):
    return HttpResponse('')
