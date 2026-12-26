# An identity without API grants keeps the containment target separate from responders.
resource "aws_iam_role" "target" {
  name = "soar-lab-target"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Action    = "sts:AssumeRole"
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
    }]
  })
}
resource "aws_iam_instance_profile" "target" {
  name = "soar-lab-target"
  role = aws_iam_role.target.name
}

variable "responder_subnet_cidr" {
  type    = string
  default = "10.0.2.0/24"
}
resource "aws_subnet" "responders" {
  vpc_id                  = aws_vpc.soar_vpc.id
  cidr_block              = var.responder_subnet_cidr
  availability_zone       = aws_subnet.public_subnet.availability_zone
  map_public_ip_on_launch = false
}
resource "aws_eip" "responders" {
  domain = "vpc"
}
resource "aws_nat_gateway" "responders" {
  allocation_id = aws_eip.responders.id
  subnet_id     = aws_subnet.public_subnet.id
  depends_on    = [aws_internet_gateway.igw]
}
resource "aws_route_table" "responders" {
  vpc_id = aws_vpc.soar_vpc.id
  route {
    cidr_block     = "0.0.0.0/0"
    nat_gateway_id = aws_nat_gateway.responders.id
  }
}
resource "aws_route_table_association" "responders" {
  subnet_id      = aws_subnet.responders.id
  route_table_id = aws_route_table.responders.id
}
resource "aws_security_group" "responders" {
  name        = "soar-lab-responders"
  description = "Private responder HTTPS egress"
  vpc_id      = aws_vpc.soar_vpc.id
  ingress     = []
  egress {
    description = "HTTPS to AWS and intelligence APIs"
    protocol    = "tcp"
    from_port   = 443
    to_port     = 443
    cidr_blocks = ["0.0.0.0/0"]
  }
}
