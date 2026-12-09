# Política de segurança

Este serviço roda com privilégios elevados e altera o firewall. Se encontrar uma vulnerabilidade, **não abra uma issue pública**. Use o recurso *Report a vulnerability* (GitHub Security Advisories) do repositório.

Exemplos do que nos interessa:

- Formas de fazer o serviço banir um IP arbitrário (ex.: IP forjado em um campo do evento).
- Formas de fazer o serviço remover regras do firewall que não criou.
- Escalonamento de privilégio pelo CLI ou pelo named pipe.
