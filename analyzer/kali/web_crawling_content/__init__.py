"""Nhóm Web crawling & content – mỗi tool một file .py riêng (dễ debug)."""
from . import (katana, hakrawler, photon, gau, waybackurls, paramspider,
               arjun, linkfinder, getjs, jsminer)

MODULES = [katana, hakrawler, photon, gau, waybackurls, paramspider,
           arjun, linkfinder, getjs, jsminer]


def register(reg, client):
    for m in MODULES:
        m.register(reg, client)
