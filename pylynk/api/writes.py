"""Explicit write operations; failures retain any recoverable partial result."""
from pylynk.api import mutations


class WriteError(ValueError):
    def __init__(self, message, partial=None):
        super().__init__(message)
        self.partial = partial


class WriteOperations:
    def _write(self, query, operation, field, result_field, inputs):
        response = self._make_request(query, {'input': inputs}, operation)
        if not response:
            raise WriteError(f"{operation}: request failed")
        if response.get('errors'):
            raise WriteError(str(response['errors']))
        payload = (response.get('data') or {}).get(field) or {}
        if payload.get('errors'):
            raise WriteError(str(payload['errors']))
        result = payload.get(result_field)
        if not result or not result.get('id'):
            raise WriteError(f"{operation}: API returned no {result_field} ID")
        return result

    def create_product(self, name, description=None):
        if not name or not name.strip():
            raise WriteError("Product name must not be blank")
        inputs = {'name': name}
        if description is not None:
            inputs['description'] = description
        return self._write(mutations.PRODUCT_CREATE, 'CreateProduct',
                           'projectGroupCreate', 'projectGroup', inputs)
