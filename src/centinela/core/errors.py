"""Excepciones de dominio de Centinela."""


class CentinelaError(Exception):
    """Error base de la aplicación."""


class ROEError(CentinelaError):
    """El ROE falta, es inválido o no está vigente."""


class ScopeViolation(CentinelaError):
    """Un objetivo está fuera del alcance autorizado."""


class TargetError(CentinelaError):
    """Objetivo inválido o no resolvible."""


class WorkspaceError(CentinelaError):
    """Problema con el workspace de escaneo."""
