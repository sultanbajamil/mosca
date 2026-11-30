resource "aws_kms_key" "signing" {
  customer_master_key_spec = "RSA_2048"
}
