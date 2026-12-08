"""Connecteur IA (serveur MCP) de Check Trade : voir connecteur-ia.md.

- oauth.py    : serveur d'autorisation OAuth 2.1 (PKCE), jetons hachés
- protocol.py : JSON-RPC MCP (initialize, tools/list, tools/call), sans état
- registry.py : déclaration et validation des outils
- tools.py    : outils de lecture et de classement
- routes.py   : blueprint Flask /mcp, /.well-known/*, /oauth/*, /api/mcp/*
"""
