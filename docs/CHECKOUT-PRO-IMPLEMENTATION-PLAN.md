# Plano de migração — Mercado Pago Checkout Pro (Orders API)

## Objetivo
Substituir somente o checkout de cartão online do ambiente de teste do Boca Delivery pelo Checkout Pro via Orders API. Preservar integralmente o Pix de produção e não publicar em produção nesta etapa.

## Base isolada
- Branch: `development/checkout-pro-card-test`
- Base: `development/card-worker-hardening-review-2026-11-26`
- Worker isolado atual: `boca-delivery-card-test`
- Firebase de teste: `boca-delivery-teste`

## Fluxo proposto
1. Frontend cria o pedido como hoje e mantém `pago=false`.
2. Frontend solicita ao Worker uma sessão Checkout Pro, enviando somente o identificador do pedido e o token Firebase.
3. Worker valida identidade, propriedade do pedido, estado, total e itens recalculados no servidor.
4. Worker cria uma order em `POST /v1/orders`, com `type=online`, `processing_mode=manual`, `capture_mode=automatic_async`, `external_reference`, `items`, `payer.email` quando disponível, e `X-Idempotency-Key` único.
5. Worker grava no pedido o identificador da order e estado pendente, usando atualização condicional para evitar duplicidade.
6. Frontend redireciona o cliente para o `checkout_url` retornado pelo Mercado Pago.
7. Webhook exclusivo de teste recebe notificações `type=order`, valida assinatura, consulta a order diretamente na API e confere referência externa, moeda, valor e vínculo com o pedido.
8. Somente quando o estado consultado indicar pagamento efetivamente aprovado/liquidado conforme o contrato da Orders API, o Worker marca `pago=true`. Retornos do navegador nunca confirmam pagamento.
9. Rotas de consulta permitem ao cliente visualizar o estado pendente/aprovado sem iniciar outra cobrança.

## Segurança e idempotência
- Access Token somente em secret do Cloudflare; nunca no frontend ou no Git.
- Não coletar nem armazenar número de cartão ou CVV.
- Nunca confiar em total, itens, UID, status ou URL enviados pelo navegador.
- Não permitir segunda order se já houver uma tentativa ativa; tratar repetição com a mesma chave idempotente.
- Não marcar como pago por `checkout_url`, página de retorno ou resposta não verificada.
- Webhook de teste separado do webhook Pix de produção.
- Não reutilizar nem modificar secrets do Worker Pix.

## Compatibilidade e escopo
- Preservar a opção Pix e seu fluxo atual sem mudanças.
- O Checkout Pro apresenta os meios de pagamento disponíveis à conta e ao país; crédito, parcelamento e débito precisam ser confirmados em teste na conta do vendedor. Não presumir que todas as modalidades ou seis parcelas estarão habilitadas automaticamente.
- Não migrar o Worker Pix nem mudar regras Firestore nesta tarefa.
- Não publicar em produção, trocar aliases Vercel ou alterar configuração de produção.

## Etapas antes de qualquer teste
1. Implementar endpoint de criação de order no Worker de teste.
2. Implementar webhook `type=order` com verificação de assinatura e consulta server-side.
3. Adicionar consulta de estado e retorno ao frontend; retirar a montagem do Card Payment Brick somente nesta branch de teste.
4. Fazer revisão estática de autenticação, validação de pedido, idempotência, CORS, assinatura e estados.
5. Executar testes sem cobrança real; depois solicitar autorização para um pagamento de teste controlado.
6. Conferir logs, documento Firestore e estado da order no Mercado Pago antes de considerar a etapa concluída.

## Referências oficiais
- Criar order: https://www.mercadopago.com.br/developers/pt/docs/checkout-pro-orders/create-order
- Webhooks Checkout Pro Orders: https://www.mercadopago.com.br/developers/pt/docs/checkout-pro-orders/notifications
- Referência Orders API: https://www.mercadopago.com.br/developers/pt/reference/online-payments/checkout-pro-orders/overview

## Implementação na branch (não implantada)
- Worker de teste: endpoint `/create-card-payment` agora cria uma Order via `POST /v1/orders`, com chave idempotente, total recalculado no servidor, pagador autenticado e limite de até 6 parcelas, com custo do parcelamento atribuído ao comprador (`installments_cost: buyer`).
- Checkout: a resposta fornece `checkout_url`; o frontend abandona o Card Payment Brick e direciona o comprador ao ambiente seguro do Mercado Pago.
- Meios: a Order solicita excluir Pix, boleto, transferência, carteira/saldo e pré-pago, mantendo crédito e débito quando habilitados pelo Mercado Pago; juros do parcelamento ficam a cargo do comprador (`installments_cost: buyer`).
- Webhook: o Worker aceita `type=order` somente no ambiente `test`, valida `x-signature`, consulta `GET /v1/orders/{id}` e só confirma o pedido se a Order estiver `processed/accredited`, em BRL, com referência e valores correspondentes e pagamento por crédito/débito.
- Estados de falha, cancelamento, expiração, estorno e chargeback não são tratados como pagamento aprovado.
- O acompanhamento do pedido mantém a URL do checkout para retomada quando necessário.

## Verificações ainda pendentes
1. Revisão estática final e testes automatizados do Worker/frontend.
2. Confirmar no painel Mercado Pago da aplicação de teste o evento **Order (Mercado Pago)** / tópico `orders`, URL `https://boca-delivery-card-test.valdivinomartinsdias89.workers.dev/webhook?environment=test` e segredo correspondente a `MP_WEBHOOK_SECRET_TEST`. Não alterar o webhook de produção nem o Worker Pix.
3. Confirmar que o secret `MP_ACCESS_TOKEN_TEST` é Access Token de teste da aplicação `Boca Delivery Cartoes Teste`; não compartilhar o valor.
4. Somente depois de revisão e autorização explícita, fazer deploy do Worker de teste e publicar preview da branch para testar um pagamento simulado.

**Situação:** código alterado apenas nesta branch GitHub. Nenhum Worker foi implantado, nenhum secret foi lido ou alterado, nenhuma configuração de webhook foi modificada e nenhum pagamento foi iniciado. Pix de produção permanece fora do escopo.
